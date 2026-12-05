// Package config provides environment-based configuration for cert-converter.
package config

import (
	"errors"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/cert-converter/internal/scanbudget"
	"github.com/cplieger/cert-converter/internal/scancadence"
	"github.com/cplieger/go/httpserver/v2"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/slogx"
	"github.com/cplieger/go/textsafe"
)

// envFalseValue is the lexical "disabled" marker for env-var parsers.
const envFalseValue = "false"

// defaultFallbackInterval is the full-rescan cadence used when
// FALLBACK_SCAN_HOURS is unset, empty, or unparseable.
const defaultFallbackInterval = 6 * time.Hour

// maxFallbackHours keeps time.Duration(n)*time.Hour from overflowing int64;
// 10y is far beyond any real re-scan cadence.
const maxFallbackHours = 87600

// MAX_SCAN_ENTRIES' value domain — the default and the ceiling — lives in
// internal/scanbudget, because internal/process and internal/watch enforce the same two
// numbers for their own walks and neither of them may import this package.

// scanEntriesRepair reports whether parsing accepted, defaulted, or clamped the
// configured MAX_SCAN_ENTRIES.
type scanEntriesRepair int

const (
	// scanEntriesAccepted means the derived budget is the configured one: an
	// explicit in-range count, or an unset/blank value taking the documented
	// default.
	scanEntriesAccepted scanEntriesRepair = iota
	// scanEntriesInvalid means the value was unparseable or non-positive and
	// scanbudget.Default was substituted.
	scanEntriesInvalid
	// scanEntriesClamped means the value was above scanbudget.Ceiling and was
	// clamped down to it.
	scanEntriesClamped
)

// fallbackRepair reports whether parsing accepted, defaulted, or clamped the
// configured value.
type fallbackRepair int

const (
	// fallbackAccepted means the derived cadence is the configured one: an
	// explicit interval, the explicit "0"/"false" opt-out (reported by
	// warnFallbackDisabled), or an unset/blank value taking the documented
	// default.
	fallbackAccepted fallbackRepair = iota
	// fallbackInvalid means the value was unparseable or non-positive and
	// defaultFallbackInterval was substituted.
	fallbackInvalid
	// fallbackClamped means the value was above maxFallbackHours and was
	// clamped down to it.
	fallbackClamped
)

// Config holds the runtime configuration for cert-converter.
type Config struct {
	Password masked.Secret
	// MetricsListenAddr is METRICS_LISTEN_ADDR read as httpserver.ListenAddr reads it;
	// empty means no listener. The composition root binds it and refuses to start
	// when the bind fails, which is the whole of its validation.
	MetricsListenAddr string
	// AllowedHosts are ALLOWED_HOSTS' entries for the ops listener; none
	// serves every Host.
	AllowedHosts []string
	// SecretFilePaths are the paths of the files that supplied PFX_PASSWORD and
	// INPUT_PFX_PASSWORD, which the composition root has the walks skip.
	SecretFilePaths []string
	InputPassword   masked.Secret
	EncoderName     convert.EncoderType
	Lifecycle       outputpolicy.Lifecycle
	Layout          outputpolicy.Layout
	PasswordStatus  passwordStatus
	// Exclude names the input paths the operator declared are not this app's to
	// convert. Excluded sources are enumerated and never converted, and their
	// earlier artifacts are orphan candidates.
	Exclude layout.ExcludeSet
	// FallbackInterval is the operator's CONFIGURED rescan cadence, not the one
	// that runs: 0 means they opted out of their own cadence, and the composition
	// root resolves what actually applies through scancadence.Effective.
	FallbackInterval time.Duration
	// MaxScanEntries is how many /input paths one scan may enumerate; the
	// composition root injects it into process.Options and reports it on the
	// startup line, so an accepted explicit value is not silent.
	MaxScanEntries  int
	Formats         outputpolicy.Formats
	FormatsExplicit bool
	// LayoutExplicit distinguishes the unset layout default from an operator who
	// deliberately selected a layout; sync-mode cleanup of the OTHER layout's
	// artifacts is gated on it.
	LayoutExplicit bool
	// InputPasswordReady is false when no input password was configured and
	// empty-password input was not explicitly enabled; PEM sources still work,
	// while bundle sources fail loud.
	InputPasswordReady bool
}

// Load reads environment variables and returns a populated Config.
func Load() (Config, error) {
	pw, err := resolvePassword()
	if err != nil {
		return Config{}, err
	}

	rawLifecycle := os.Getenv("OUTPUT_LIFECYCLE")
	lifecycle, lifecycleKnown := outputpolicy.ParseLifecycle(rawLifecycle)
	if !lifecycleKnown {
		slog.Warn("unknown OUTPUT_LIFECYCLE, using the default",
			"value", rejectedValue(rawLifecycle), "using", string(lifecycle), "expected", outputpolicy.LifecycleModes())
	}

	formats, formatsExplicit, formatsValid := resolveFormats()
	if !formatsValid && lifecycle == outputpolicy.LifecycleSync {
		slog.Warn("OUTPUT_LIFECYCLE=sync is disabled because OUTPUT_FORMATS is invalid; orphans are reported instead of deleted",
			"using", string(outputpolicy.LifecycleWarn),
			"remediation", "fix OUTPUT_FORMATS before enabling destructive output reconciliation")
		lifecycle = outputpolicy.LifecycleWarn
	}
	layoutMode, layoutExplicit, lifecycle := resolveLayout(lifecycle)
	exclude, lifecycle := resolveExcludePaths(lifecycle)
	inputPassword, err := resolveInputPassword()
	if err != nil {
		return Config{}, err
	}

	rawEncoder := os.Getenv("PFX_ENCODER")
	encName, known := convert.EncoderName(rawEncoder)
	if !known {
		slog.Warn("unknown PFX_ENCODER, using the default profile",
			"value", rejectedValue(rawEncoder), "using", string(encName), "expected", convert.EncoderNames())
	}
	warnLegacyEncoderProtection(encName)

	fallbackInterval, rawFallback, repair := fallbackIntervalFromEnv()
	warnFallbackRepaired(rawFallback, repair)
	warnFallbackDisabled(fallbackInterval)
	maxScanEntries, rawScanEntries, scanRepair := maxScanEntriesFromEnv()
	warnMaxScanEntriesRepaired(rawScanEntries, scanRepair)
	// Warned last (see warnPasswordStrength), so the weak-password WARN lands after
	// the delivery, lifecycle, encoder, fallback and scan-ceiling diagnostics rather
	// than ahead of them.
	warnPasswordStrength(pw.Status, pw.Channel, pw.BlankFile)

	return Config{
		Password:           pw.Value,
		InputPassword:      inputPassword.Value,
		InputPasswordReady: inputPassword.Ready,
		SecretFilePaths:    slices.DeleteFunc([]string{pw.FilePath, inputPassword.FilePath}, func(p string) bool { return p == "" }),
		EncoderName:        encName,
		Lifecycle:          lifecycle,
		Formats:            formats,
		FormatsExplicit:    formatsExplicit,
		Layout:             layoutMode,
		LayoutExplicit:     layoutExplicit,
		Exclude:            exclude,
		FallbackInterval:   fallbackInterval,
		MaxScanEntries:     maxScanEntries,
		PasswordStatus:     pw.Status,
		MetricsListenAddr:  httpserver.ListenAddr(os.Getenv("METRICS_LISTEN_ADDR"), ""),
		AllowedHosts:       strings.Split(os.Getenv("ALLOWED_HOSTS"), ","),
	}, nil
}

// FallbackInterval returns the CONFIGURED FALLBACK_SCAN_HOURS as a duration, parsed
// with the same rules Load applies. It is the operator's own cadence, not the cadence
// that runs: 0 means they opted out of that cadence, and every consumer resolves what
// actually applies through scancadence.Effective, which floors the interval at
// scancadence.Floor — so 0 selects the floor rather than disabling the rescan.
func FallbackInterval() time.Duration {
	interval, _, _ := fallbackIntervalFromEnv()
	return interval
}

// fallbackIntervalFromEnv reads FALLBACK_SCAN_HOURS and returns the effective
// interval, the raw configured value (what a diagnostic must quote), and how the
// parse had to repair it.
func fallbackIntervalFromEnv() (interval time.Duration, raw string, repair fallbackRepair) {
	raw = os.Getenv("FALLBACK_SCAN_HOURS")
	interval, repair = parseFallbackInterval(raw)
	return interval, raw, repair
}

// maxScanEntriesFromEnv reads MAX_SCAN_ENTRIES and returns the effective budget, the
// raw configured value (what a diagnostic must quote), and how the parse had to
// repair it.
func maxScanEntriesFromEnv() (limit int, raw string, repair scanEntriesRepair) {
	raw = os.Getenv("MAX_SCAN_ENTRIES")
	limit, repair = parseMaxScanEntries(raw)
	return limit, raw, repair
}

// LogLevel returns the effective LOG_LEVEL as a slog level.
func LogLevel() slog.Level {
	lvl, _, _ := logLevelFromEnv()
	return lvl
}

// logLevelFromEnv is the single home for the LOG_LEVEL name and its info
// default, shared by the silent LogLevel reader and by WarnInvalidLogLevel.
func logLevelFromEnv() (lvl slog.Level, raw string, ok bool) {
	raw = os.Getenv("LOG_LEVEL")
	lvl, ok = slogx.ParseLevel(raw, slog.LevelInfo)
	return lvl, raw, ok
}

// WarnInvalidLogLevel emits the operator-facing diagnostic for an unparseable
// LOG_LEVEL.
func WarnInvalidLogLevel() {
	lvl, raw, ok := logLevelFromEnv()
	if ok {
		return
	}
	slog.Warn("invalid LOG_LEVEL, using default",
		"value", rejectedValue(raw), "default", strings.ToLower(lvl.String()))
}

// parseFallbackInterval parses a FALLBACK_SCAN_HOURS value into a re-scan
// cadence and reports how the value had to be repaired to get there.
func parseFallbackInterval(v string) (time.Duration, fallbackRepair) {
	trimmed := strings.TrimSpace(v)
	switch strings.ToLower(trimmed) {
	case "0", envFalseValue:
		return 0, fallbackAccepted
	case "":
		return defaultFallbackInterval, fallbackAccepted
	default:
		n, err := strconv.ParseInt(trimmed, 10, 64)
		// A valid decimal too large for int64 is still a positive above-ceiling
		// value: clamp it like 87601 instead of misreading overflow as malformed
		// input. isPositiveOverflow owns that rule for both numeric parsers.
		if isPositiveOverflow(trimmed, err) || (err == nil && n > maxFallbackHours) {
			return time.Duration(maxFallbackHours) * time.Hour, fallbackClamped
		}
		if err == nil && n > 0 {
			return time.Duration(n) * time.Hour, fallbackAccepted
		}
		return defaultFallbackInterval, fallbackInvalid
	}
}

// isPositiveOverflow reports whether a trimmed value is a valid decimal too large
// for int64, and therefore an above-ceiling number rather than malformed input.
func isPositiveOverflow(trimmed string, err error) bool {
	digits := strings.TrimPrefix(trimmed, "+")
	return errors.Is(err, strconv.ErrRange) &&
		strings.Trim(digits, "0123456789") == ""
}

// parseMaxScanEntries parses a MAX_SCAN_ENTRIES value into the number of /input
// paths one scan may enumerate, and reports how the value had to be repaired to get
// there.
func parseMaxScanEntries(v string) (int, scanEntriesRepair) {
	trimmed := strings.TrimSpace(v)
	if trimmed == "" {
		return scanbudget.Default, scanEntriesAccepted
	}
	// Atoi rather than ParseInt: the budget is an int, so parsing at the target
	// width keeps the clamp from needing a narrowing conversion, and an
	// int-overflowing value still arrives as ErrRange.
	n, err := strconv.Atoi(trimmed)
	if isPositiveOverflow(trimmed, err) || (err == nil && n > scanbudget.Ceiling) {
		return scanbudget.Ceiling, scanEntriesClamped
	}
	if err == nil && n > 0 {
		return n, scanEntriesAccepted
	}
	return scanbudget.Default, scanEntriesInvalid
}

// maxRejectedValueLogLen bounds the raw env value a rejection diagnostic quotes. An
// operator's configured value is short, and nothing upstream of these parsers bounds
// what the environment holds.
const maxRejectedValueLogLen = 128

// rejectedValue renders a rejected env value for a log attribute: this app's
// single-line normalization, bounded at maxRejectedValueLogLen with the truncation
// marker charged inside the limit. A value below the budget carrying no unsafe rune is
// quoted byte for byte.
func rejectedValue(raw string) string {
	text, _ := textsafe.SanitizeSingleLineCapped(raw, maxRejectedValueLogLen, logtext.Marker)
	return text
}

// warnFallbackRepaired emits the operator-facing diagnostic for a
// FALLBACK_SCAN_HOURS value the parser could not use as configured.
func warnFallbackRepaired(raw string, repair fallbackRepair) {
	switch repair {
	case fallbackClamped:
		slog.Warn("FALLBACK_SCAN_HOURS too large, clamping",
			"value", rejectedValue(raw), "max_hours", maxFallbackHours)
	case fallbackInvalid:
		slog.Warn("invalid FALLBACK_SCAN_HOURS, using default",
			"value", rejectedValue(raw), "default", defaultFallbackInterval.String(),
			"expected", "a whole number of hours, or 0/false to disable the periodic rescan")
	case fallbackAccepted:
		// The configured cadence was used as-is.
	}
}

// warnMaxScanEntriesRepaired emits the operator-facing diagnostic for a
// MAX_SCAN_ENTRIES value the parser could not use as configured.
func warnMaxScanEntriesRepaired(raw string, repair scanEntriesRepair) {
	switch repair {
	case scanEntriesClamped:
		slog.Warn("MAX_SCAN_ENTRIES too large, clamping",
			"value", rejectedValue(raw), "max_entries", scanbudget.Ceiling)
	case scanEntriesInvalid:
		slog.Warn("invalid MAX_SCAN_ENTRIES, using default",
			"value", rejectedValue(raw), "default", scanbudget.Default,
			"expected", "a whole number of entries between 1 and "+strconv.Itoa(scanbudget.Ceiling)+" (there is no value that disables the budget)")
	case scanEntriesAccepted:
		// The configured budget was used as-is; nothing to report.
	}
}

// warnFallbackDisabled warns when the operator's own periodic rescan never runs,
// because nothing else in the process reports it: the explicit 0/false opt-out
// removed it.
func warnFallbackDisabled(interval time.Duration) {
	if interval > 0 {
		return
	}
	slog.Warn("FALLBACK_SCAN_HOURS is 0/false: no routine periodic re-scan on your own cadence; "+
		"a renewal whose fsnotify event never arrived, and an /input watch silently dropped by an unmount or remount, "+
		"wait for the watcher's slower full-tree reconciliation instead (this record's scan_floor names it, and the health-marker "+
		"freshness deadline is derived from it, so a wedged watch loop is still reported unhealthy)",
		append(scancadence.CoverageAttrs(interval),
			"remediation", "unset FALLBACK_SCAN_HOURS (or set it to a whole number of hours no greater than 24) if a missed renewal should be recovered on your own cadence rather than on the reconciliation floor")...)
}

// warnLegacyEncoderProtection warns when the selected profile is one of the two
// legacy ones, whose bundles are only nominally protected however strong
// PFX_PASSWORD is.
func warnLegacyEncoderProtection(name convert.EncoderType) {
	// Which profiles are weak, and by how much, is internal/convert's profile
	// table to answer: it owns the (MAC, cert, key) algorithm triple, so a profile
	// added there arrives here already classified instead of needing a second
	// enumeration that would silently omit it.
	prot := convert.ProtectionOf(name)
	if !prot.NominalOnly {
		return
	}
	remediation := "use PFX_ENCODER=modern2023 unless the consuming device accepts nothing else; " +
		"if it does not, keep /output and every copy of it as sensitive as the private keys themselves"
	if prot.WeakCertCipher {
		remediation = "use PFX_ENCODER=modern2023, or legacydes if the device needs SHA-1 but not RC2; " +
			"if it accepts nothing else, keep /output and every copy of it as sensitive as the private keys themselves"
	}
	slog.Warn("PFX_ENCODER selects a legacy PKCS#12 profile: its bundles carry a single-iteration "+
		"HMAC-SHA-1 MAC, so the password embedded in every generated PFX file can be searched "+
		"offline at about one hash per guess and the private key follows from it",
		"encoder", string(name),
		"mac_iterations", prot.MACIterations, "modern_mac_iterations", convert.ModernMACIterations,
		"remediation", remediation)
}
