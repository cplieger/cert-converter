package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"strings"

	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/pathinside"
)

// resolveFormats reads OUTPUT_FORMATS and reports how many tokens the parser had to
// reject and where, the positions capped like any log attribute.
func resolveFormats() (formats outputpolicy.Formats, explicit, valid bool) {
	raw := os.Getenv("OUTPUT_FORMATS")
	formats, rejected := outputpolicy.ParseFormats(raw)
	valid = len(rejected) == 0
	if !valid {
		slog.Warn("OUTPUT_FORMATS contains unrecognized formats; ignoring them",
			"count", len(rejected), "positions", logtext.Positions(rejected),
			"using", strings.Join(formats.Names(), ","),
			"expected", outputpolicy.FormatNames())
	}
	explicit = valid && outputpolicy.FormatsExplicit(raw)
	return formats, explicit, valid
}

// resolveLayout reads OUTPUT_LAYOUT. An unrecognised value falls back to the
// default layout and forces the non-deleting lifecycle: a scan must never
// delete under a layout the operator did not choose.
func resolveLayout(lifecycle outputpolicy.Lifecycle) (outputpolicy.Layout, bool, outputpolicy.Lifecycle) {
	raw := os.Getenv("OUTPUT_LAYOUT")
	layoutMode, known := outputpolicy.ParseLayout(raw)
	if !known {
		slog.Warn("unknown OUTPUT_LAYOUT, using the default layout with report-only lifecycle",
			"using", string(layoutMode), "expected", outputpolicy.LayoutModes())
		lifecycle = outputpolicy.LifecycleWarn
	}
	return layoutMode, outputpolicy.LayoutExplicit(raw), lifecycle
}

// errEmptyInputPassword reports an explicitly configured blank input-bundle
// password without the opt-in that acknowledges empty-password PFX decoding.
// Each return site appends the remedy for the channel that supplied the value.
var errEmptyInputPassword = errors.New("the configured input PFX password is empty or blank")

// The remedies for errEmptyInputPassword: a configured file wins over
// INPUT_PFX_PASSWORD, so setting INPUT_PFX_PASSWORD alone cannot fix a blank file.
const (
	emptyInputFileRemedy = "Write a password into the file INPUT_PFX_PASSWORD_FILE names, " +
		"or unset INPUT_PFX_PASSWORD_FILE and set INPUT_PFX_PASSWORD"
	emptyInputEnvRemedy = "Set INPUT_PFX_PASSWORD to a password, or unset it to turn PFX input off"
)

// resolveExcludePaths reads INPUT_EXCLUDE_PATHS: a comma-separated list of
// root-relative paths under /input the operator has declared are not this app's
// to convert. A rejected entry is WARNed, dropped, and forces the non-deleting
// lifecycle, exactly as an invalid OUTPUT_FORMATS or OUTPUT_LAYOUT does: an
// operator intent this app could only partly parse must never authorize a
// deletion.
func resolveExcludePaths(lifecycle outputpolicy.Lifecycle) (layout.ExcludeSet, outputpolicy.Lifecycle) {
	raw := os.Getenv("INPUT_EXCLUDE_PATHS")
	if strings.TrimSpace(raw) == "" {
		return layout.ExcludeSet{}, lifecycle
	}
	var accepted []string
	var rejected []int
	for i, token := range strings.Split(raw, ",") {
		entry := strings.TrimSpace(token)
		if entry == "" {
			// "a,,b" carries no intent in the empty slot; nothing to reject.
			continue
		}
		if !validExcludePath(entry) {
			rejected = append(rejected, i+1)
			continue
		}
		accepted = append(accepted, entry)
	}
	if len(rejected) > 0 {
		slog.Warn("INPUT_EXCLUDE_PATHS contains entries that are not usable relative paths; ignoring them",
			"count", len(rejected), "positions", logtext.Positions(rejected),
			"remediation", "name each entry as a path relative to /input, without a leading slash and without any .. component")
		if lifecycle == outputpolicy.LifecycleSync {
			slog.Warn("OUTPUT_LIFECYCLE=sync is disabled because INPUT_EXCLUDE_PATHS is partly unusable; orphans are reported instead of deleted",
				"using", string(outputpolicy.LifecycleWarn),
				"remediation", "fix the rejected entries before enabling destructive output reconciliation")
			lifecycle = outputpolicy.LifecycleWarn
		}
	}
	return layout.NewExcludeSet(accepted), lifecycle
}

// validExcludePath reports whether one entry is a usable root-relative path.
// The confined *os.Root already makes an escape impossible, so this guard is
// about the entry meaning what the operator thinks it means: an absolute or
// escaping entry can never match a root-relative walk path. The ".." component is
// judged as written, before cleaning, so "a/../b" is refused as the remediation
// says rather than silently read as "b"; "." is refused rather than excluding the
// whole tree.
func validExcludePath(entry string) bool {
	return pathinside.IsLocalName(entry) && !pathinside.HasDotDot(entry) && path.Clean(entry) != "."
}

type resolvedInputPassword struct {
	Value    masked.Secret
	FilePath string
	Ready    bool
}

// resolveInputPassword resolves the password used to DECODE PKCS#12 input
// bundles. An unset password leaves bundle input disabled while PEM conversion
// remains available. A configured password must be non-blank: go-pkcs12 verifies
// the bundle MAC before parsing certificates and keys, so that secret is the
// trust boundary around parser work the dependency cannot preflight itself.
func resolveInputPassword() (resolvedInputPassword, error) {
	secret, source, envSet, secretErr := envx.SecretWithSource("INPUT_PFX_PASSWORD")
	password := secret.Reveal()
	configured := envSet || source == envx.SecretSourceFile
	var blankSecretFile error
	if secretErr != nil {
		var missing *envx.MissingError
		switch {
		case errors.As(secretErr, &missing):
			password = ""
		case errors.Is(secretErr, envx.ErrBlankSecretFile):
			password, blankSecretFile = "", secretErr
		default:
			return resolvedInputPassword{}, secretErr
		}
	}
	status := classifyPassword(password)
	if encErr := checkPasswordEncodable(password); encErr != nil {
		return resolvedInputPassword{}, fmt.Errorf("%w. The value was supplied via %s", encErr, inputPasswordChannel(source))
	}
	if status != passwordConfigured {
		if !configured {
			return resolvedInputPassword{}, nil
		}
		switch {
		case blankSecretFile != nil:
			return resolvedInputPassword{}, fmt.Errorf("%w: %w. %s", errEmptyInputPassword, blankSecretFile, emptyInputFileRemedy)
		case source == envx.SecretSourceFile:
			return resolvedInputPassword{}, fmt.Errorf("%w. %s", errEmptyInputPassword, emptyInputFileRemedy)
		}
		return resolvedInputPassword{}, fmt.Errorf("%w. %s", errEmptyInputPassword, emptyInputEnvRemedy)
	}
	// Below every refusal, so a file that stops startup never draws advice to
	// remove the working INPUT_PFX_PASSWORD.
	warnBothInputPasswordChannels(source)
	if source == envx.SecretSourceFile {
		slog.Info("input bundle password configured", "source", inputPasswordChannel(source))
	}
	return resolvedInputPassword{
		Value:    masked.NewSecret(password),
		Ready:    true,
		FilePath: secretFilePath("INPUT_PFX_PASSWORD", source),
	}, nil
}

// warnBothInputPasswordChannels warns when a usable file won over a non-empty
// INPUT_PFX_PASSWORD. The input pair has no blank opt-out, so a file that
// reaches this point always holds a usable password.
func warnBothInputPasswordChannels(source envx.SecretSource) {
	if source != envx.SecretSourceFile || os.Getenv("INPUT_PFX_PASSWORD") == "" {
		return
	}
	slog.Warn("both INPUT_PFX_PASSWORD and INPUT_PFX_PASSWORD_FILE are set; the file wins and INPUT_PFX_PASSWORD is ignored",
		"source", inputPasswordChannel(source),
		"remediation", "remove INPUT_PFX_PASSWORD from the environment so there is one place to change the secret")
}

// inputPasswordChannel names the variable an operator must edit to change the
// input bundle password.
func inputPasswordChannel(source envx.SecretSource) string {
	if source == envx.SecretSourceFile {
		return "INPUT_PFX_PASSWORD_FILE"
	}
	return "INPUT_PFX_PASSWORD"
}
