package config

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/cert-converter/internal/scanbudget"
	"github.com/cplieger/cert-converter/internal/scancadence"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/slogx/capture"
)

func TestLoad_empty_password_optout_warns_only_on_unrecognized_values(t *testing.T) {
	// slog.Default is process-global: this test swaps it, so it must not run
	// in parallel with anything that logs.
	for _, tc := range []struct {
		name     string
		optout   string
		wantWarn bool
	}{
		{"explicit false is silent", "false", false},
		{"uppercase FALSE is silent", "FALSE", false},
		{"padded false is silent", "  false  ", false},
		{"unset is silent", "", false},
		{"true is silent", "true", false},
		{"1 warns", "1", true},
		{"yes warns", "yes", true},
		{"on warns", "on", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", tc.optout)

			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			warned := logs.CountLevel(slog.LevelWarn, "unrecognized PFX_ALLOW_EMPTY_PASSWORD") > 0
			if warned != tc.wantWarn {
				t.Errorf("Load() with PFX_ALLOW_EMPTY_PASSWORD=%q warned = %v, want %v (log: %v)",
					tc.optout, warned, tc.wantWarn, logs.Messages())
			}
		})
	}
}

func TestLoad_unrecognized_allow_empty_password_logs_no_value(t *testing.T) {
	// A Compose file that fills PFX_ALLOW_EMPTY_PASSWORD from the password's
	// secret by mistake must not put that secret in the log: the WARN names the
	// setting and the accepted spellings, never the value it rejected.
	const secret = "sentinel-optout-pfx-password"
	t.Setenv("PFX_PASSWORD", secret)
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", secret)

	logs := capture.Default(t)

	if _, err := Load(); err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if !logs.HasAttr("unrecognized PFX_ALLOW_EMPTY_PASSWORD", "expected", "true or false") {
		t.Errorf("Load() logged %v, want the unrecognized opt-out WARN naming the accepted spellings", logs.Messages())
	}
	for _, r := range logs.Records() {
		if strings.Contains(r.Message, secret) {
			t.Errorf("Load() leaked the opt-out value in message %q", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Key, secret) || strings.Contains(a.Value.String(), secret) {
				t.Errorf("Load() leaked the opt-out value in attr %s=%v on %q", a.Key, a.Value, r.Message)
			}
			return true
		})
	}
}

// TestParseFallbackInterval pins the derived cadence for every shape of
// FALLBACK_SCAN_HOURS, and — alongside each value — the repair classification
// Load turns into a diagnostic. The two travel together so a value can never
// change class without this table saying so.
func TestParseFallbackInterval(t *testing.T) {
	for _, tc := range []struct {
		name       string
		val        string
		want       time.Duration
		wantRepair fallbackRepair
	}{
		{"empty uses default", "", 6 * time.Hour, fallbackAccepted},
		{"zero", "0", 0, fallbackAccepted},
		{"false", "false", 0, fallbackAccepted},
		{"FALSE", "FALSE", 0, fallbackAccepted},
		{"valid", "12", 12 * time.Hour, fallbackAccepted},
		{"one", "1", 1 * time.Hour, fallbackAccepted},
		{"negative", "-1", 6 * time.Hour, fallbackInvalid},
		// Non-canonical zeros reach the numeric branch (the "0" switch case
		// only matches the literal string "0"), so they exercise the n > 0
		// boundary: ParseInt yields 0, which must NOT be treated as a positive
		// interval. Pins the n > 0 guard: a parsed zero falls through to the
		// default, never accepted as a (disabling) zero interval.
		{"non-canonical zero", "00", 6 * time.Hour, fallbackInvalid},
		{"signed zero", "+0", 6 * time.Hour, fallbackInvalid},
		{"non-numeric", "abc", 6 * time.Hour, fallbackInvalid},
		// strconv reports ErrRange (not ErrSyntax) once the digit prefix
		// overflows, even when junk follows, so a malformed value must stay
		// malformed instead of being mistaken for an above-ceiling number.
		{"overflowing prefix with junk", "999999999999999999999999999999x", 6 * time.Hour, fallbackInvalid},
		{"leading spaces", "  12", 12 * time.Hour, fallbackAccepted},
		{"trailing spaces", "12  ", 12 * time.Hour, fallbackAccepted},
		{"padded zero", " 0 ", 0, fallbackAccepted},
		{"padded false", " false ", 0, fallbackAccepted},
		{"padded empty uses default", "   ", 6 * time.Hour, fallbackAccepted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, repair := parseFallbackInterval(tc.val)
			if got != tc.want {
				t.Errorf("parseFallbackInterval(%q) = %v, want %v", tc.val, got, tc.want)
			}
			if repair != tc.wantRepair {
				t.Errorf("parseFallbackInterval(%q) repair = %s, want %s",
					tc.val, repairName(repair), repairName(tc.wantRepair))
			}
		})
	}
}

// repairName renders a fallbackRepair for a test failure message. Test-local on
// purpose: the production type needs no String method for its own diagnostics,
// which are message-per-case rather than formatted from the enum.
func repairName(r fallbackRepair) string {
	switch r {
	case fallbackAccepted:
		return "fallbackAccepted"
	case fallbackInvalid:
		return "fallbackInvalid"
	case fallbackClamped:
		return "fallbackClamped"
	}
	return "fallbackRepair(" + strconv.Itoa(int(r)) + ")"
}

func TestParseFallbackInterval_clamps_excessive_values(t *testing.T) {
	for _, tc := range []struct {
		name       string
		val        string
		want       time.Duration
		wantRepair fallbackRepair
	}{
		// 87600h (10 years) is the clamp ceiling: at the ceiling the value
		// passes through unchanged; above it the value is clamped down to it.
		{"at ceiling unclamped", "87600", 87600 * time.Hour, fallbackAccepted},
		{"one above ceiling clamped", "87601", 87600 * time.Hour, fallbackClamped},
		{"far above ceiling clamped", "1000000", 87600 * time.Hour, fallbackClamped},
		// Beyond int64: a valid decimal that overflows is still a positive
		// above-ceiling value, so it clamps rather than falling through to the
		// 6h default. An optional leading "+" is still a valid decimal.
		{"beyond int64 clamped", "999999999999999999999999999999", 87600 * time.Hour, fallbackClamped},
		{"signed beyond int64 clamped", "+999999999999999999999999999999", 87600 * time.Hour, fallbackClamped},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, repair := parseFallbackInterval(tc.val)
			if got != tc.want {
				t.Errorf("parseFallbackInterval(%q) = %v, want %v", tc.val, got, tc.want)
			}
			if repair != tc.wantRepair {
				t.Errorf("parseFallbackInterval(%q) repair = %s, want %s",
					tc.val, repairName(repair), repairName(tc.wantRepair))
			}
		})
	}
}

// TestFallbackInterval_is_silent pins the exported reader's contract for every
// parse class: the health subcommand calls it on every probe, so it must never
// emit startup diagnostics. This is the regression the parser/Load split exists
// to prevent: with the WARNs back in the parser, a misconfigured or
// above-ceiling FALLBACK_SCAN_HOURS printed a startup-shaped WARN on every
// healthcheck, forever.
// slog.Default is process-global, so this test must not run in parallel with
// anything that logs.
func TestFallbackInterval_is_silent(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want time.Duration
	}{
		{"", 6 * time.Hour},
		{"   ", 6 * time.Hour},
		{"abc", 6 * time.Hour},
		{"-1", 6 * time.Hour},
		{"00", 6 * time.Hour},
		{"87601", 87600 * time.Hour},
		{"999999999999999999999999999999", 87600 * time.Hour},
		{"12", 12 * time.Hour},
		{"0", 0},
		{"false", 0},
	} {
		t.Run(tc.raw, func(t *testing.T) {
			t.Setenv("FALLBACK_SCAN_HOURS", tc.raw)

			logs := capture.Default(t)

			if got := FallbackInterval(); got != tc.want {
				t.Errorf("FallbackInterval() with FALLBACK_SCAN_HOURS=%q = %v, want %v", tc.raw, got, tc.want)
			}
			if logs.Len() != 0 {
				t.Errorf("FallbackInterval() with FALLBACK_SCAN_HOURS=%q logged %v, want no records: "+
					"the health subcommand calls it on every probe", tc.raw, logs.Messages())
			}
		})
	}
}

// TestLoad_warns_when_the_fallback_value_is_repaired pins the two repair
// diagnostics at their new home. Both values are silently repaired, so the WARN
// naming the setting is the operator's only way to tell an intended
// cadence from a default or a clamp. Message text, level and attribute keys are
// asserted verbatim: an operator's grep keys on them. Exactly one record per process start, and the derived value is asserted
// beside the warning so the two cannot drift.
// slog.Default is process-global, so this test must not run in parallel with
// anything that logs.
func TestLoad_warns_when_the_fallback_value_is_repaired(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		want     time.Duration
		message  string
		attrKey  string
		attrWant string
	}{
		{
			name: "invalid value uses default", raw: "abc", want: 6 * time.Hour,
			message: "invalid FALLBACK_SCAN_HOURS, using default", attrKey: "default", attrWant: "6h0m0s",
		},
		{
			name: "excessive value is clamped", raw: "87601", want: 87600 * time.Hour,
			message: "FALLBACK_SCAN_HOURS too large, clamping", attrKey: "max_hours", attrWant: "87600",
		},
		{
			name: "padded invalid value uses default", raw: " abc\t", want: 6 * time.Hour,
			message: "invalid FALLBACK_SCAN_HOURS, using default", attrKey: "default", attrWant: "6h0m0s",
		},
		{
			name: "padded excessive value is clamped", raw: " 87601 ", want: 87600 * time.Hour,
			message: "FALLBACK_SCAN_HOURS too large, clamping", attrKey: "max_hours", attrWant: "87600",
		},
		{
			name: "a control-bearing value uses default", raw: "12\x1b[31mh", want: 6 * time.Hour,
			message: "invalid FALLBACK_SCAN_HOURS, using default", attrKey: "default", attrWant: "6h0m0s",
		},
		{
			name: "an overflowing value is clamped", raw: strings.Repeat("9", 300), want: 87600 * time.Hour,
			message: "FALLBACK_SCAN_HOURS too large, clamping", attrKey: "max_hours", attrWant: "87600",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("FALLBACK_SCAN_HOURS", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.FallbackInterval != tc.want {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q FallbackInterval = %v, want %v",
					tc.raw, cfg.FallbackInterval, tc.want)
			}
			if n := logs.CountLevel(slog.LevelWarn, tc.message); n != 1 {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q logged %d WARN records matching %q, want exactly 1 (logs %v)",
					tc.raw, n, tc.message, logs.Messages())
			}
			if n := logs.CountExact(tc.message); n != 1 {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q logged %d records with the exact message %q, want 1 (logs %v)",
					tc.raw, n, tc.message, logs.Messages())
			}
			assertValueOmitted(t, logs, tc.message, tc.raw)
			if !logs.HasAttr(capture.Message(tc.message), capture.AttrName(tc.attrKey), tc.attrWant) {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q WARN %q = %q, want %q=%q (logs %v)",
					tc.raw, tc.attrKey, mustAttr(t, logs, tc.message, tc.attrKey), tc.attrKey, tc.attrWant, logs.Messages())
			}
		})
	}
}

// TestLoad_does_not_repair_a_usable_fallback_value keeps invalid-value and
// clamp diagnostics off accepted values. The explicit 0/false opt-outs still
// emit warnFallbackDisabled, which is pinned by its dedicated test below.
func TestLoad_does_not_repair_a_usable_fallback_value(t *testing.T) {
	for _, raw := range []string{"", "   ", "12", "1", "87600", "  12", "0", "false"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("FALLBACK_SCAN_HOURS", raw)

			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			for _, unwanted := range []string{
				"invalid FALLBACK_SCAN_HOURS, using default",
				"FALLBACK_SCAN_HOURS too large, clamping",
			} {
				if n := logs.Count(unwanted); n != 0 {
					t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q logged %d records matching %q, want none (logs %v)",
						raw, n, unwanted, logs.Messages())
				}
			}
		})
	}
}

// mustAttr renders an attribute for a failure message, or a marker when the
// record carried no such key.
func mustAttr(t *testing.T, logs *capture.Recorder, msgSub, key string) string {
	t.Helper()
	got, ok := logs.AttrValue(capture.Message(msgSub), capture.AttrName(key))
	if !ok {
		return "<absent>"
	}
	return got
}

// assertValueOmitted checks that the rejection WARN matching msgSub carries no
// "value" attribute and does not quote raw anywhere (rule 10.2 of the app
// security standard: name a rejected setting, never its value).
func assertValueOmitted(t *testing.T, logs *capture.Recorder, msgSub, raw string) {
	t.Helper()
	if got, ok := logs.AttrValue(capture.Message(msgSub), "value"); ok {
		t.Errorf("the WARN matching %q carries value=%q; a rejected value may be a pasted credential", msgSub, got)
	}
	if trimmed := strings.TrimSpace(raw); trimmed != "" {
		for _, msg := range logs.Messages() {
			if strings.Contains(msg, trimmed) {
				t.Errorf("record %q quotes the rejected value %q", msg, raw)
			}
		}
	}
}

// messageIndex reports the position of the first captured record whose message
// contains sub, failing the test when none does: an order assertion against an
// absent record would otherwise pass vacuously.
func messageIndex(t *testing.T, logs *capture.Recorder, sub string) int {
	t.Helper()
	for i, msg := range logs.Messages() {
		if strings.Contains(msg, sub) {
			return i
		}
	}
	t.Fatalf("no captured record matches %q (logs %v)", sub, logs.Messages())
	return -1
}

// TestLoad_emits_the_empty_password_warning_last pins the emission order Load
// chooses deliberately: the WARN for an unset password under the opt-out is
// emitted after the lifecycle, encoder, fallback and scan-ceiling diagnostics, so the records
// explaining the rest of the configuration are not buried beneath it. Nothing
// else pins the order, so moving the call next to the status decision that
// feeds it would silently reshuffle every startup log with the suite still green.
// Serial: it swaps slog.Default().
func TestLoad_emits_the_empty_password_warning_last(t *testing.T) {
	// PFX_PASSWORD stays unset (TestMain): an empty one is blank, which has
	// its own WARN.
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")
	t.Setenv("OUTPUT_LIFECYCLE", "delete")
	t.Setenv("PFX_ENCODER", "modern2029")
	t.Setenv("FALLBACK_SCAN_HOURS", "abc")
	t.Setenv("MAX_SCAN_ENTRIES", "abc")

	logs := capture.Default(t)

	if _, err := Load(); err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}

	strength := messageIndex(t, logs, "PFX_PASSWORD is empty")
	for _, earlier := range []string{
		"unknown OUTPUT_LIFECYCLE",
		"unknown PFX_ENCODER",
		"invalid FALLBACK_SCAN_HOURS",
		"invalid MAX_SCAN_ENTRIES",
	} {
		if i := messageIndex(t, logs, earlier); i > strength {
			t.Errorf("Load() logged %q at index %d, after the password-strength WARN at index %d: the strength WARN is emitted last so the diagnostics explaining the configuration are not buried beneath it (logs %v)",
				earlier, i, strength, logs.Messages())
		}
	}
}

// blankPathCells are the PFX_ALLOW_EMPTY_PASSWORD and KEY states a blank
// KEY_FILE path is refused under: the opt-out unset, false and true, each with
// KEY absent, present-empty and populated. absent marks an unset variable.
var blankPathCells = func() (cells []struct{ optout, env string }) {
	for _, optout := range []string{absent, "false", "true"} {
		for _, env := range []string{absent, "", "a-real-password"} {
			cells = append(cells, struct{ optout, env string }{optout, env})
		}
	}
	return cells
}()

// absent is the blankPathCells marker for a variable left unset.
const absent = "<unset>"

// setUnlessAbsent sets key to value, or leaves it unset when value is absent.
func setUnlessAbsent(t *testing.T, key, value string) {
	t.Helper()
	if value != absent {
		t.Setenv(key, value)
	}
}

// A PFX_PASSWORD_FILE that is set but empty or only whitespace names no file,
// so Load refuses it with an error naming the variable, whatever PFX_PASSWORD
// and PFX_ALLOW_EMPTY_PASSWORD hold. Falling back to PFX_PASSWORD would invert
// the file-wins rule silently, and the opt-out covers a blank password, never a
// blank path.
func TestLoad_refuses_a_blank_PFX_PASSWORD_FILE(t *testing.T) {
	for _, path := range []string{"", " \t "} {
		for _, cell := range blankPathCells {
			t.Run(fmt.Sprintf("path %q, PFX_ALLOW_EMPTY_PASSWORD %q, PFX_PASSWORD %q", path, cell.optout, cell.env), func(t *testing.T) {
				t.Setenv("PFX_PASSWORD_FILE", path)
				setUnlessAbsent(t, "PFX_PASSWORD", cell.env)
				setUnlessAbsent(t, "PFX_ALLOW_EMPTY_PASSWORD", cell.optout)

				logs := capture.Default(t)

				_, err := Load()
				if !errors.Is(err, envx.ErrBlankSecretFilePath) || !strings.Contains(err.Error(), "secret PFX_PASSWORD from PFX_PASSWORD_FILE") {
					t.Errorf("Load() = %v, want envx.ErrBlankSecretFilePath naming PFX_PASSWORD and PFX_PASSWORD_FILE", err)
				}
				rejectBlankPointerFallbackWarn(t, logs, "PFX_PASSWORD_FILE")
			})
		}
	}
}

// rejectBlankPointerFallbackWarn fails the test when logs hold a WARN claiming a
// blank fileKey falls back to the direct variable or is opened as a filename;
// envx refuses a blank path.
func rejectBlankPointerFallbackWarn(t *testing.T, logs *capture.Recorder, fileKey string) {
	t.Helper()
	for _, old := range []string{fileKey + " is set but blank", "password is taken from", "treated as a filename"} {
		if logs.Contains(old) {
			t.Errorf("Load() logged the obsolete blank-path fallback WARN (%q) for %s; logs %v", old, fileKey, logs.Messages())
		}
	}
}

// TestLoad_blank_password_reports_only_the_blank_warning pins how a blank
// PFX_PASSWORD starts under the opt-out: envx refuses it as ErrBlankSecret, and
// the opt-out lets it through as the empty password, so generated PFX files
// carry the empty password, not the blank value. One WARN says so and names the
// variable to fix. The padding WARN and the generic empty-password WARN stay
// silent: the first would tell the operator to trim a password that is not
// used, and the second repeats the report. Serial: it swaps slog.Default().
func TestLoad_blank_password_reports_only_the_blank_warning(t *testing.T) {
	for _, password := range []string{" ", "\t\n ", "\u00a0", "\ufeff"} {
		t.Run(strconv.Quote(password), func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", password)
			// A blank password only gets past the guard with the opt-out set.
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.Password.Reveal() != "" || cfg.PasswordStatus != passwordEmpty {
				t.Errorf("Load(PFX_PASSWORD=%q) password %q, status %q; want the empty password", password, cfg.Password.Reveal(), cfg.PasswordStatus)
			}

			const blankWarn = "PFX_PASSWORD is blank; starting with an empty PFX password"
			if n := logs.CountLevel(slog.LevelWarn, blankWarn); n != 1 {
				t.Errorf("Load(PFX_PASSWORD=%q) logged %d WARN records matching %q, want exactly 1 (logs %v)",
					password, n, blankWarn, logs.Messages())
			}
			if !logs.AttrContains(capture.Message(blankWarn), "remediation", "set PFX_PASSWORD to a real value") {
				t.Errorf("Load(PFX_PASSWORD=%q) blank WARN does not name the fix (logs %v)", password, logs.Messages())
			}
			if n := logs.Count("PFX_PASSWORD is empty"); n != 0 {
				t.Errorf("Load(PFX_PASSWORD=%q) logged %d generic empty-password records, want 0: the blank WARN already reports it (logs %v)",
					password, n, logs.Messages())
			}
			if n := logs.Count(paddedPasswordWarn); n != 0 {
				t.Errorf("Load(PFX_PASSWORD=%q) logged %d records matching %q, want none: the blank password is already reported, and this line's remediation sends the operator to fix the wrong thing (logs %v)",
					password, n, paddedPasswordWarn, logs.Messages())
			}
		})
	}
}

// TestLoad_warns_when_the_fallback_rescan_is_disabled pins the startup WARN for
// the FALLBACK_SCAN_HOURS opt-out, which names a latency tradeoff: the watcher
// keeps a reconciliation floor and a health-marker deadline in every
// configuration, so the operator gives up recovery on their own cadence only.
// It fires only for the explicit opt-out: an empty, whitespace-only or invalid
// value falls back to the supervised 6h default without it (an invalid one draws
// its own repair WARN). The interval is asserted beside the warning so the two
// cannot drift. Serial: it swaps slog.Default().
func TestLoad_warns_when_the_fallback_rescan_is_disabled(t *testing.T) {
	// Matches only the opt-out WARN: the repair diagnostics read "invalid
	// FALLBACK_SCAN_HOURS, ..." and "FALLBACK_SCAN_HOURS too large, ...".
	const optOutWarn = "FALLBACK_SCAN_HOURS is 0/false"

	for _, tc := range []struct {
		name         string
		raw          string
		wantInterval time.Duration
		wantWarn     bool
	}{
		{"zero opts out and warns", "0", 0, true},
		{"false opts out and warns", "false", 0, true},
		{"uppercase FALSE opts out and warns", "FALSE", 0, true},
		{"padded zero opts out and warns", " 0 ", 0, true},
		{"unset default is silent", "", 6 * time.Hour, false},
		{"whitespace-only value is silent", "   ", 6 * time.Hour, false},
		{"invalid value draws no opt-out WARN", "abc", 6 * time.Hour, false},
		{"non-canonical zero draws no opt-out WARN", "00", 6 * time.Hour, false},
		{"explicit interval is silent", "12", 12 * time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("FALLBACK_SCAN_HOURS", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.FallbackInterval != tc.wantInterval {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q FallbackInterval = %v, want %v",
					tc.raw, cfg.FallbackInterval, tc.wantInterval)
			}

			warnings := logs.CountLevel(slog.LevelWarn, optOutWarn)
			if (warnings > 0) != tc.wantWarn {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q logged %d WARN records matching %q, want warn = %v (logs %v)",
					tc.raw, warnings, optOutWarn, tc.wantWarn, logs.Messages())
			}
			if !tc.wantWarn {
				return
			}
			if warnings != 1 {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q logged %d opt-out WARN records, want exactly 1 (logs %v)",
					tc.raw, warnings, logs.Messages())
			}
			// What the operator gives up, what still covers them, and the way back.
			for _, want := range []string{"no routine periodic re-scan", "reconciliation", "freshness deadline"} {
				if !logs.Contains(want) {
					t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q WARN does not name %q (logs %v)",
						tc.raw, want, logs.Messages())
				}
			}
			if !logs.AttrContains(optOutWarn, "remediation", "FALLBACK_SCAN_HOURS") {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q WARN carries no remediation naming the variable (logs %v)",
					tc.raw, logs.Messages())
			}
			// The message points at THIS record for the number ("this record's scan_floor
			// names it"), so the attribute is part of the contract rather than decoration:
			// in the 0/false + LOG_LEVEL=warn posture this is the only record that carries
			// the effective reconciliation cadence, the INFO startup line being both
			// suppressed at that level and emitted after this one.
			if !logs.HasAttr(optOutWarn, "scan_floor", scancadence.Floor.String()) {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q WARN does not carry scan_floor=%v, the number its own message sends the operator to (logs %v)",
					tc.raw, scancadence.Floor, logs.Messages())
			}
			// "disabled" rather than "0s" is the operator's confirmation that the opt-out
			// took effect, and it is what keeps scan_floor beside it from reading as the
			// cadence they configured.
			if !logs.HasAttr(optOutWarn, "fallback_scan", "disabled") {
				t.Errorf("Load() with FALLBACK_SCAN_HOURS=%q WARN does not report fallback_scan=disabled (logs %v)",
					tc.raw, logs.Messages())
			}
		})
	}
}

// TestLoad_password_file_is_verbatim_and_takes_precedence_over_env pins both
// halves of the mounted-secret contract: the file wins over PFX_PASSWORD, and
// its value is the file's bytes apart from at most one trailing line ending.
// Edge spaces and tabs, a second trailing newline and a leading newline are
// content: trimming them would protect every generated .pfx with a password
// nobody configured, while encoding and health stay green.
func TestLoad_password_file_is_verbatim_and_takes_precedence_over_env(t *testing.T) {
	for _, tc := range []struct {
		name     string
		contents string
		want     string
	}{
		{"edge whitespace is content, one trailing newline is not", "  from-file\n", "  from-file"},
		{"a trailing tab is content", "from-file\t\n", "from-file\t"},
		{"a CRLF line ending is removed whole", "from-file\r\n", "from-file"},
		{"only ONE trailing newline is removed", "from-file\n\n", "from-file\n"},
		{"a leading newline is content", "\nfrom-file", "\nfrom-file"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pfx-password")
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PFX_PASSWORD", "from-env")
			t.Setenv("PFX_PASSWORD_FILE", path)
			t.Setenv("PFX_ENCODER", "")

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with PFX_PASSWORD_FILE = %v, want nil", err)
			}
			if cfg.Password.Reveal() != tc.want {
				t.Errorf("Load() Password = %q, want %q (the file wins over PFX_PASSWORD, and its bytes are the password apart from one trailing line ending)",
					cfg.Password.Reveal(), tc.want)
			}
		})
	}
}

func TestLoad_unreadable_password_file_fails_loudly(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(t *testing.T) string
	}{
		{"missing file", func(t *testing.T) string {
			return filepath.Join(t.TempDir(), "absent")
		}},
		// A readable file the operator could reach by hand: envx still refuses
		// the path, and the refusal must not degrade to PFX_PASSWORD.
		{"uncleaned path with .. is rejected", func(t *testing.T) string {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "pfx"), []byte("from-file"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(filepath.Join(dir, "sub"), 0o700); err != nil {
				t.Fatal(err)
			}
			// Built by concatenation: filepath.Join would clean the ".." away.
			return dir + "/sub/../pfx"
		}},
		// Which other paths envx refuses is envx's contract, not this app's,
		// so only the traversing path above is pinned: it is a startup
		// failure the opt-out cannot rescue.
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "from-env")
			t.Setenv("PFX_PASSWORD_FILE", tc.setup(t))
			// The opt-out must not rescue a broken secret file.
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

			_, err := Load()
			if err == nil {
				t.Fatal("Load() = nil error, want a startup failure for an unusable PFX_PASSWORD_FILE")
			} else if errors.Is(err, errEmptyPassword) {
				t.Errorf("Load() = %v, want the underlying secret-file error, not errEmptyPassword", err)
			}
			// The refusal names PFX_PASSWORD_FILE itself.
			if !strings.Contains(err.Error(), "from PFX_PASSWORD_FILE") {
				t.Errorf("Load() = %v, want the refusal to name PFX_PASSWORD_FILE", err)
			}
		})
	}
}

func TestLoad_empty_password_optout_requires_literal_true(t *testing.T) {
	for _, tc := range []struct {
		name      string
		optout    string
		wantAllow bool
	}{
		{"lowercase true allows", "true", true},
		{"uppercase TRUE allows", "TRUE", true},
		{"mixed-case True allows", "True", true},
		{"padded true allows", "  true  ", true},
		{"padded uppercase allows", " TRUE ", true},
		{"1 does not allow", "1", false},
		{"yes does not allow", "yes", false},
		{"on does not allow", "on", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "")
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", tc.optout)

			_, err := Load()

			if tc.wantAllow && err != nil {
				t.Errorf("Load() with PFX_ALLOW_EMPTY_PASSWORD=%q got err %v, want nil (trimmed, case-insensitive true opts out)", tc.optout, err)
			}
			if !tc.wantAllow && !errors.Is(err, errEmptyPassword) {
				t.Errorf("Load() with PFX_ALLOW_EMPTY_PASSWORD=%q got err %v, want errEmptyPassword (only literal true opts out)", tc.optout, err)
			}
		})
	}
}

// TestLoad_password_status_agrees_with_its_warning pins that the
// Config.PasswordStatus main reports and the empty or blank password WARN
// ("PFX_PASSWORD is ...") agree, and that a real password draws neither. Load
// emits other startup records, the padding WARN included, so the assertion
// covers that family only. Serial: it mutates env and slog.Default.
func TestLoad_password_status_agrees_with_its_warning(t *testing.T) {
	for _, tc := range []struct {
		name        string
		password    string
		wantStatus  passwordStatus
		wantWarnSub string
	}{
		{"unset reports empty", absent, passwordEmpty, "PFX_PASSWORD is empty"},
		// envx refuses a set value that is blank, the empty string included,
		// and the opt-out lets it through as the empty password.
		{"empty is blank, so empty", "", passwordEmpty, "PFX_PASSWORD is blank"},
		{"single space is blank, so empty", " ", passwordEmpty, "PFX_PASSWORD is blank"},
		{"tab and newline are blank, so empty", "\t\n ", passwordEmpty, "PFX_PASSWORD is blank"},
		{"real value is configured", "s3cret", passwordConfigured, ""},
		{"padded value is configured", "  s3cret  ", passwordConfigured, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setUnlessAbsent(t, "PFX_PASSWORD", tc.password)
			// A blank password only reaches the warning with the opt-out set;
			// without it Load refuses to start (errEmptyPassword).
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			if cfg.PasswordStatus != tc.wantStatus {
				t.Errorf("Load() with PFX_PASSWORD=%q status = %q, want %q", tc.password, cfg.PasswordStatus, tc.wantStatus)
			}
			if tc.wantWarnSub == "" {
				if logs.Contains("PFX_PASSWORD is ") {
					t.Errorf("Load() with PFX_PASSWORD=%q logged %v, want no empty or blank password WARN for a real password",
						tc.password, logs.Messages())
				}
				return
			}
			if n := logs.CountLevel(slog.LevelWarn, tc.wantWarnSub); n != 1 {
				t.Errorf("Load() with PFX_PASSWORD=%q logged %d WARN records matching %q, want 1 (logs %v)",
					tc.password, n, tc.wantWarnSub, logs.Messages())
			}
			if !logs.AttrContains(capture.Message(tc.wantWarnSub), "remediation", "PFX_PASSWORD") {
				t.Errorf("Load() with PFX_PASSWORD=%q WARN is missing an actionable remediation attr (logs %v)",
					tc.password, logs.Messages())
			}
		})
	}
}

func TestLogLevel(t *testing.T) {
	for _, tc := range []struct {
		name   string
		raw    string
		want   slog.Level
		wantOK bool
	}{
		{"unset uses info default", "", slog.LevelInfo, true},
		{"debug", "debug", slog.LevelDebug, true},
		{"uppercase INFO", "INFO", slog.LevelInfo, true},
		{"padded warn", "  warn  ", slog.LevelWarn, true},
		{"warning alias", "warning", slog.LevelWarn, true},
		{"error", "error", slog.LevelError, true},
		{"slog offset", "info+2", slog.LevelInfo + 2, true},
		{"unparseable reports not ok and keeps info", "loud", slog.LevelInfo, false},
		{"a control-bearing value is normalized in the WARN", "de\x1bbug", slog.LevelInfo, false},
		{"an overflowing value is clamped", strings.Repeat("x", 300), slog.LevelInfo, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LOG_LEVEL", tc.raw)

			// LogLevel is the silent reader (like FallbackInterval); the
			// diagnostic is WarnInvalidLogLevel's, so a parse failure is only
			// observable through the captured WARN. Serial: capture.Default
			// swaps slog.Default().
			logs := capture.Default(t)

			if lvl := LogLevel(); lvl != tc.want {
				t.Errorf("LogLevel() with LOG_LEVEL=%q = %v, want %v", tc.raw, lvl, tc.want)
			}
			if logs.Len() != 0 {
				t.Errorf("LogLevel() with LOG_LEVEL=%q logged %v; it must stay silent so the "+
					"health subcommand does not reprint a startup WARN on every probe",
					tc.raw, logs.Messages())
			}

			WarnInvalidLogLevel()

			warned := logs.Contains("invalid LOG_LEVEL")
			if warned == tc.wantOK {
				t.Fatalf("WarnInvalidLogLevel() with LOG_LEVEL=%q warned = %v, want %v (logs %v)",
					tc.raw, warned, !tc.wantOK, logs.Messages())
			}
			if tc.wantOK {
				return
			}
			assertValueOmitted(t, logs, "invalid LOG_LEVEL", tc.raw)
			wantDefault := strings.ToLower(tc.want.String())
			if got := mustAttr(t, logs, "invalid LOG_LEVEL", "default"); got != wantDefault {
				t.Errorf("the WARN for LOG_LEVEL=%q carried default=%q, want %q (the level actually in effect)",
					tc.raw, got, wantDefault)
			}
		})
	}
}

func TestLoad_password_file_log_records_source_without_secret_or_path(t *testing.T) {
	const secret = "sup3r-s3cret-pfx-value"
	path := filepath.Join(t.TempDir(), "pfx-password")
	if err := os.WriteFile(path, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unsetEnv(t, "PFX_PASSWORD")
	t.Setenv("PFX_PASSWORD_FILE", path)

	logs := capture.Default(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() with PFX_PASSWORD_FILE = %v, want nil", err)
	}
	if cfg.Password.Reveal() != secret {
		t.Fatalf("Load() Password = %q, want the file's contents", cfg.Password.Reveal())
	}

	if !logs.HasAttr("PFX password configured", "source", "PFX_PASSWORD_FILE") {
		t.Errorf("Load() logged %v, want a record naming PFX_PASSWORD_FILE as the secret source", logs.Messages())
	}
	// Walk every captured record end to end, the form the sibling
	// TestLoad_env_password_logs_no_secret_source documents: it catches the secret
	// or the mount path leaking as an attr under ANY message, not only the one that
	// carries it today.
	for _, r := range logs.Records() {
		if strings.Contains(r.Message, secret) || strings.Contains(r.Message, path) {
			t.Errorf("Load() leaked the PFX password or the secret-mount path in message %q", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Value.String(), secret) || strings.Contains(a.Value.String(), path) {
				t.Errorf("Load() leaked the PFX password or the secret-mount path in attr %s=%v on %q", a.Key, a.Value, r.Message)
			}
			return true
		})
	}
}

func TestLoad_env_password_logs_no_secret_source(t *testing.T) {
	const (
		secret       = "sentinel-env-pfx-password"
		secretSource = "PFX_PASSWORD_FILE"
	)
	t.Setenv("PFX_PASSWORD", secret)
	t.Setenv("PFX_ENCODER", "")

	logs := capture.Default(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if cfg.Password.Reveal() != secret {
		t.Fatalf("Load() Password = %q, want the configured environment value", cfg.Password.Reveal())
	}

	if n := logs.Count("PFX password configured"); n != 0 {
		t.Errorf("Load() logged %v, want no secret-source record when PFX_PASSWORD_FILE is unset", logs.Messages())
	}
	// Count reads messages only, so walk every captured record end to end: the
	// password must not appear in a message, an attribute key or an attribute
	// value, and with PFX_PASSWORD_FILE unset no record names that variable.
	for _, r := range logs.Records() {
		if strings.Contains(r.Message, secretSource) {
			t.Errorf("Load() named the unset %s in message %q", secretSource, r.Message)
		}
		if strings.Contains(r.Message, secret) {
			t.Errorf("Load() leaked the environment-sourced PFX password in message %q", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Key, secret) || strings.Contains(a.Value.String(), secret) {
				t.Errorf("Load() leaked the environment-sourced PFX password in attr %s=%v on %q", a.Key, a.Value, r.Message)
			}
			if strings.Contains(a.Key, secretSource) || strings.Contains(a.Value.String(), secretSource) {
				t.Errorf("Load() named the unset %s in attr %s=%v on %q", secretSource, a.Key, a.Value, r.Message)
			}
			return true
		})
	}
}

func TestLoad_unknown_encoder_warns_and_falls_back_to_modern2023(t *testing.T) {
	// slog.Default is process-global: this test swaps it, so it must not run
	// in parallel with anything that logs.
	for _, tc := range []struct {
		name     string
		raw      string
		wantName convert.EncoderType
		wantWarn bool
	}{
		{"unrecognized value warns and falls back", "modern2029", convert.EncNameModern2023, true},
		{"typo in a known name warns", "legcy", convert.EncNameModern2023, true},
		{"unset is silent and defaults", "", convert.EncNameModern2023, false},
		{"recognized alias is silent", "modern", convert.EncNameModern2023, false},
		{"recognized legacy is silent", "legacy", convert.EncNameLegacyDES, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("PFX_ENCODER", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with PFX_ENCODER=%q = %v, want nil (an unknown value must not fail startup)", tc.raw, err)
			}
			if cfg.EncoderName != tc.wantName {
				t.Errorf("Load() with PFX_ENCODER=%q EncoderName = %q, want %q", tc.raw, cfg.EncoderName, tc.wantName)
			}
			warned := logs.CountLevel(slog.LevelWarn, "unknown PFX_ENCODER") > 0
			if warned != tc.wantWarn {
				t.Errorf("Load() with PFX_ENCODER=%q warned = %v, want %v (log: %v)", tc.raw, warned, tc.wantWarn, logs.Messages())
			}
			if tc.wantWarn {
				assertValueOmitted(t, logs, "unknown PFX_ENCODER", tc.raw)
			}
			// The message says only "using the default profile", so these two attrs
			// are the record's only statement of WHICH profile is in effect and which
			// spellings are accepted. Dropping either, or wiring a stale list, leaves
			// every assertion above green while the operator loses the answer.
			if tc.wantWarn && !logs.HasAttr("unknown PFX_ENCODER", "using", string(tc.wantName)) {
				t.Errorf("Load() with PFX_ENCODER=%q WARN does not name the effective profile %q (logs %v)", tc.raw, tc.wantName, logs.Messages())
			}
			if tc.wantWarn && !logs.HasAttr("unknown PFX_ENCODER", "expected", "[modern2023 modern2026 legacydes legacyrc2]") {
				t.Errorf("Load() with PFX_ENCODER=%q WARN does not list every canonical profile (logs %v)", tc.raw, logs.Messages())
			}
		})
	}
}

// TestLoad_warns_when_a_legacy_encoder_profile_is_selected pins
// warnLegacyEncoderProtection. Both legacy profiles derive the MAC key with one
// HMAC-SHA-1 iteration, and the MAC is what verifies a password guess, so this
// WARN is the operator's only statement of that state at LOG_LEVEL=warn. The two
// iteration attributes are the actionable content; both come from
// internal/convert's profile table, so a go-pkcs12 change to its own counts is
// guarded there. legacyrc2's remediation, which names legacydes as the step
// down, is reached only here. Serial: it swaps slog.Default().
func TestLoad_warns_when_a_legacy_encoder_profile_is_selected(t *testing.T) {
	const legacyWarn = "PFX_ENCODER selects a legacy PKCS#12 profile"

	for _, tc := range []struct {
		name            string
		raw             string
		wantWarn        bool
		wantEncoder     convert.EncoderType
		wantRemediation string
	}{
		{"legacydes warns", "legacydes", true, convert.EncNameLegacyDES, "unless the consuming device accepts nothing else"},
		{"the legacy alias warns", "legacy", true, convert.EncNameLegacyDES, "unless the consuming device accepts nothing else"},
		{"legacyrc2 warns and names legacydes as the step down", "legacyrc2", true, convert.EncNameLegacyRC2, "or legacydes if the device needs SHA-1 but not RC2"},
		{"modern2023 is silent", "modern2023", false, convert.EncNameModern2023, ""},
		{"modern2026 is silent", "modern2026", false, convert.EncNameModern2026, ""},
		{"an unknown value falls back to modern2023 and is silent here", "modern2029", false, convert.EncNameModern2023, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("PFX_ENCODER", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with PFX_ENCODER=%q = %v, want nil", tc.raw, err)
			}
			if cfg.EncoderName != tc.wantEncoder {
				t.Fatalf("Load() with PFX_ENCODER=%q EncoderName = %q, want %q", tc.raw, cfg.EncoderName, tc.wantEncoder)
			}
			warned := logs.CountLevel(slog.LevelWarn, legacyWarn) > 0
			if warned != tc.wantWarn {
				t.Errorf("Load() with PFX_ENCODER=%q warned about legacy protection = %v, want %v (logs %v)",
					tc.raw, warned, tc.wantWarn, logs.Messages())
			}
			if !tc.wantWarn {
				return
			}
			if logs.CountLevel(slog.LevelWarn, legacyWarn) != 1 {
				t.Errorf("Load() with PFX_ENCODER=%q logged %d legacy-profile records, want exactly 1 per process start (logs %v)",
					tc.raw, logs.CountLevel(slog.LevelWarn, legacyWarn), logs.Messages())
			}
			if !logs.HasAttr(legacyWarn, "encoder", string(tc.wantEncoder)) {
				t.Errorf("Load() with PFX_ENCODER=%q WARN does not name the effective profile %q (logs %v)",
					tc.raw, tc.wantEncoder, logs.Messages())
			}
			// The pair is the record's whole quantitative claim: without it the operator is
			// asked to take "only nominally protected" on faith, and a dependency bump that
			// moved either number would go unnoticed.
			if !logs.HasAttr(legacyWarn, "mac_iterations", "1") {
				t.Errorf("Load() with PFX_ENCODER=%q WARN does not carry mac_iterations=1 (logs %v)", tc.raw, logs.Messages())
			}
			if !logs.HasAttr(legacyWarn, "modern_mac_iterations", "2048") {
				t.Errorf("Load() with PFX_ENCODER=%q WARN does not carry modern_mac_iterations=2048, so the 1 above has nothing to be read against (logs %v)",
					tc.raw, logs.Messages())
			}
			if !logs.AttrContains(legacyWarn, "remediation", tc.wantRemediation) {
				t.Errorf("Load() with PFX_ENCODER=%q remediation does not name %q (logs %v)", tc.raw, tc.wantRemediation, logs.Messages())
			}
		})
	}
}

// TestCheckPasswordEncodable_refuses_every_unrepresentable_shape pins that each
// shape PKCS#12 cannot carry is refused, names its shape and remediation, and
// keeps the secret out of the error, whose text reaches the startup log.
func TestCheckPasswordEncodable_refuses_every_unrepresentable_shape(t *testing.T) {
	for _, tc := range []struct {
		name            string
		password        string
		wantMessage     string
		wantRemediation string
		secretNeedle    string
	}{
		{
			name:            "invalid UTF-8",
			password:        string([]byte{0xff}) + "sentinel-secret",
			wantMessage:     "not valid UTF-8",
			wantRemediation: "supply a text secret",
			secretNeedle:    "sentinel-secret",
		},
		{
			name:            "non-BMP character",
			password:        "sentinel-secret-\U0001F600",
			wantMessage:     "outside the Basic Multilingual Plane",
			wantRemediation: "choose a password made of BMP characters",
			secretNeedle:    "sentinel-secret",
		},
		{
			name:            "embedded NUL",
			password:        "sentinel-secret\x00",
			wantMessage:     "contains a NUL byte",
			wantRemediation: "strip NUL bytes from the secret",
			secretNeedle:    "sentinel-secret",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkPasswordEncodable(tc.password)
			if !errors.Is(err, errUnencodablePassword) {
				t.Fatalf("checkPasswordEncodable(%q) = %v, want errUnencodablePassword: the container must refuse to start", tc.password, err)
			}
			got := err.Error()
			if !strings.Contains(got, tc.wantMessage) || !strings.Contains(got, tc.wantRemediation) {
				t.Errorf("checkPasswordEncodable(%q) = %q, want shape %q and remediation %q",
					tc.password, got, tc.wantMessage, tc.wantRemediation)
			}
			if strings.Contains(got, tc.secretNeedle) {
				t.Errorf("checkPasswordEncodable(%q) leaked the password in %q", tc.password, got)
			}
		})
	}
}

// TestCheckPasswordEncodable_invalid_utf8_wins_over_non_bmp pins the branch precedence:
// a password that is both invalid UTF-8 and carries a non-BMP rune reports only the
// UTF-8 shape, so the operator gets one actionable reason rather than two.
func TestCheckPasswordEncodable_invalid_utf8_wins_over_non_bmp(t *testing.T) {
	t.Parallel()
	err := checkPasswordEncodable(string([]byte{0xff}) + "pw-\U0001F600")
	if err == nil {
		t.Fatal("checkPasswordEncodable = nil, want a refusal")
	}
	if !strings.Contains(err.Error(), "not valid UTF-8") {
		t.Errorf("checkPasswordEncodable = %v, want the invalid-UTF-8 reason", err)
	}
	if strings.Contains(err.Error(), "Basic Multilingual Plane") {
		t.Errorf("checkPasswordEncodable = %v, want only the invalid-UTF-8 reason", err)
	}
}

// TestCheckPasswordEncodable_accepts_a_usable_password pins that the gate does not
// reject what PKCS#12 can carry: an ordinary ASCII password, a BMP non-ASCII one, and
// the empty password (whose acceptability is the PFX_ALLOW_EMPTY_PASSWORD opt-out's
// business, not this gate's).
func TestCheckPasswordEncodable_accepts_a_usable_password(t *testing.T) {
	t.Parallel()
	for _, pw := range []string{"", "hunter2", "pässwörd-Ünicode", "日本語パスワード"} {
		if err := checkPasswordEncodable(pw); err != nil {
			t.Errorf("checkPasswordEncodable(%q) = %v, want nil", pw, err)
		}
	}
}

// TestLoad_rejects_a_whitespace_only_password pins that PFX_PASSWORD=" ", a
// quoting slip in a compose file or .env, is refused rather than embedded in
// every bundle as the only protection on the private key, and that the opt-out
// treats a blank value as it treats an unset one.
func TestLoad_rejects_a_whitespace_only_password(t *testing.T) {
	for _, tc := range []struct {
		name, password, allowEmpty string
		wantErr                    bool
	}{
		{"a single space is blank", " ", "", true},
		{"tabs and newlines are blank", "\t\n ", "", true},
		{"exactly empty is blank", "", "", true},
		{"the opt-out accepts a blank value", " ", "true", false},
		{"a real password is accepted", "hunter2", "", false},
		{"a password with inner spaces is not blank", "two words", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", tc.password)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", tc.allowEmpty)

			_, err := Load()
			if tc.wantErr {
				if !errors.Is(err, errEmptyPassword) {
					t.Errorf("Load(PFX_PASSWORD=%q) = %v, want errEmptyPassword", tc.password, err)
				}
				return
			}
			if err != nil {
				t.Errorf("Load(PFX_PASSWORD=%q, allow=%q) = %v, want nil", tc.password, tc.allowEmpty, err)
			}
		})
	}
}

// TestLoad_refuses_an_unencodable_password pins that the encoding gate is reached from
// Load, not just callable in isolation: the container must not start.
func TestLoad_refuses_an_unencodable_password(t *testing.T) {
	t.Setenv("PFX_PASSWORD", "pw-\U0001F600")
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

	_, err := Load()
	if !errors.Is(err, errUnencodablePassword) {
		t.Fatalf("Load(non-BMP password) = %v, want errUnencodablePassword", err)
	}
	if !strings.Contains(err.Error(), "supplied via PFX_PASSWORD") {
		t.Errorf("Load(non-BMP env password) = %v, want the refusal to name the channel that supplied the secret", err)
	}
}

// TestLoad_blank_secret_file_obeys_the_same_optout pins that PFX_ALLOW_EMPTY_PASSWORD
// means ONE thing regardless of how the secret was delivered: a blank PFX_PASSWORD_FILE
// starts WITH the opt-out and fails with errEmptyPassword WITHOUT it, exactly like a
// blank PFX_PASSWORD. An unusable file (unreadable, oversized, rejected path) is never
// rescued; that is TestLoad_unreadable_password_file_fails_loudly.
func TestLoad_blank_secret_file_obeys_the_same_optout(t *testing.T) {
	blankFile := func(t *testing.T) string {
		t.Helper()
		path := filepath.Join(t.TempDir(), "blank")
		if err := os.WriteFile(path, []byte("   \n\t"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	t.Run("blank file without the opt-out is errEmptyPassword", func(t *testing.T) {
		unsetEnv(t, "PFX_PASSWORD")
		t.Setenv("PFX_PASSWORD_FILE", blankFile(t))
		t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

		if _, err := Load(); !errors.Is(err, errEmptyPassword) {
			t.Errorf("Load(blank file, no opt-out) = %v, want errEmptyPassword", err)
		}
	})

	t.Run("blank file with the opt-out starts", func(t *testing.T) {
		unsetEnv(t, "PFX_PASSWORD")
		t.Setenv("PFX_PASSWORD_FILE", blankFile(t))
		t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

		logs := capture.Default(t)

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load(blank file, opt-out) = %v, want nil: the opt-out must mean the same thing for both channels", err)
		}
		if cfg.Password.Reveal() != "" {
			t.Errorf("Password = %q, want empty: a blank file must never silently fall back to PFX_PASSWORD", cfg.Password.Reveal())
		}
		// The blank file draws its own WARN, never the configured-secret INFO.
		if n := logs.CountLevel(slog.LevelWarn, "PFX_PASSWORD_FILE is blank"); n != 1 {
			t.Errorf("Load(blank file, opt-out) logged %d WARN records naming the blank secret file, want 1 (logs %v)",
				n, logs.Messages())
		}
		if logs.Contains("PFX password configured") {
			t.Errorf("Load(blank file, opt-out) logged the configured-secret INFO for a blank file (logs %v)", logs.Messages())
		}
	})

	// A blank file under the opt-out draws one WARN, logPasswordDelivery's
	// blank-file record. warnPasswordStrength's generic record, whose remediation
	// points PFX_PASSWORD_FILE at a mounted secret the operator already set,
	// stays silent.
	t.Run("the only guidance is to write the secret into the mounted file", func(t *testing.T) {
		unsetEnv(t, "PFX_PASSWORD")
		t.Setenv("PFX_PASSWORD_FILE", blankFile(t))
		t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

		logs := capture.Default(t)

		if _, err := Load(); err != nil {
			t.Fatalf("Load(blank file, opt-out) = %v, want nil", err)
		}

		const blankFileWarn = "PFX_PASSWORD_FILE is blank"
		if n := logs.CountLevel(slog.LevelWarn, "empty PFX password"); n != 1 {
			t.Errorf("Load(blank file, opt-out) logged %d WARN records reporting the empty password, want exactly 1 (logs %v)",
				n, logs.Messages())
		}
		if n := logs.Count("PFX_PASSWORD is empty"); n != 0 {
			t.Errorf("Load(blank file, opt-out) logged %d generic empty-password records, want 0: the channel-specific WARN already reports it (logs %v)",
				n, logs.Messages())
		}
		if !logs.AttrContains(blankFileWarn, "remediation", "write the secret into the mounted file") {
			t.Errorf("Load(blank file, opt-out) %q WARN does not tell the operator to write the secret into the mounted file (logs %v)",
				blankFileWarn, logs.Messages())
		}
		// No record may send an operator to point PFX_PASSWORD_FILE at a secret
		// when it is already pointed at one. Checked across every attr of every
		// record, not just the remediation of the record that carried it, so a
		// future diagnostic repeating the wrong advice is caught too.
		for _, r := range logs.Records() {
			r.Attrs(func(a slog.Attr) bool {
				if strings.Contains(a.Value.String(), "point PFX_PASSWORD_FILE") {
					t.Errorf("Load(blank file, opt-out) record %q carries %s=%v, telling the operator to point PFX_PASSWORD_FILE at a secret it is already pointed at",
						r.Message, a.Key, a.Value)
				}
				return true
			})
		}
	})

	t.Run("a blank file never falls back to PFX_PASSWORD", func(t *testing.T) {
		t.Setenv("PFX_PASSWORD", "from-env")
		t.Setenv("PFX_PASSWORD_FILE", blankFile(t))
		t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

		cfg, err := Load()
		if err != nil {
			t.Fatalf("Load = %v, want nil", err)
		}
		if cfg.Password.Reveal() == "from-env" {
			t.Error("a blank secret file fell back to PFX_PASSWORD; the file channel exists to be authoritative")
		}
	})
}

// TestLoad_blank_secret_file_error_names_the_file_variable pins the startup
// diagnostic: a blank secret file must fail as errEmptyPassword AND name
// PFX_PASSWORD_FILE, which tells an operator which mounted secret to repair,
// and never the path. Classifying the error alone stays green if Load stops wrapping envx's
// ErrBlankSecret.
func TestLoad_blank_secret_file_error_names_the_file_variable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blank-pfx-password")
	if err := os.WriteFile(path, []byte("  \n\t"), 0o600); err != nil {
		t.Fatal(err)
	}
	unsetEnv(t, "PFX_PASSWORD")
	t.Setenv("PFX_PASSWORD_FILE", path)
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

	_, err := Load()
	if !errors.Is(err, errEmptyPassword) {
		t.Fatalf("Load(blank password file) = %v, want errEmptyPassword", err)
	}
	if !errors.Is(err, envx.ErrBlankSecret) {
		t.Errorf("Load(blank password file) = %v, want errors.Is(..., envx.ErrBlankSecret)", err)
	}
	if !strings.Contains(err.Error(), "from PFX_PASSWORD_FILE") {
		t.Errorf("Load(blank password file) error = %q, want it to name PFX_PASSWORD_FILE", err)
	}
	if strings.Contains(err.Error(), path) || strings.Contains(err.Error(), filepath.Base(path)) {
		t.Errorf("Load(blank password file) error = %q, names the secret file path %q or its name", err, path)
	}
	if !strings.HasSuffix(err.Error(), ". "+wantOutputFileRemedy) {
		t.Errorf("Load(blank password file) error = %q, want remediation for the configured file channel", err)
	}
}

// The output refusal's summary and remedies as an operator must read them,
// written apart from the constants so an edited message fails the tests that
// check it.
const (
	wantOutputSummary    = "the resolved PFX password is empty or blank"
	wantOutputEnvRemedy  = "Set PFX_PASSWORD, or set PFX_ALLOW_EMPTY_PASSWORD=true"
	wantOutputFileRemedy = "Write a password into the file PFX_PASSWORD_FILE names, or unset PFX_PASSWORD_FILE and set PFX_PASSWORD, or set PFX_ALLOW_EMPTY_PASSWORD=true"
)

// TestLoad_empty_password_remedy_names_the_channel_that_supplied_it pins that
// each refused output value is answered with the whole fix for its own channel:
// an unset password, and a value envx refuses as blank on either channel (empty,
// whitespace, a Hangul filler). A blank file is never answered with "Set
// PFX_PASSWORD": the file wins, so that advice changes nothing.
func TestLoad_empty_password_remedy_names_the_channel_that_supplied_it(t *testing.T) {
	for _, tc := range []struct {
		name, env, file, content, remedy string
		envxBlank                        bool // envx itself refused the value as blank
	}{
		{"unset", absent, absent, "", wantOutputEnvRemedy, false},
		{"empty env", "", absent, "", wantOutputEnvRemedy, true},
		{"whitespace env", " \t", absent, "", wantOutputEnvRemedy, true},
		{"whitespace file", absent, "pfx", "  \n", wantOutputFileRemedy, true},
		{"Hangul filler file", absent, "pfx", "\u3164", wantOutputFileRemedy, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setUnlessAbsent(t, "PFX_PASSWORD", tc.env)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")
			if tc.file != absent {
				path := filepath.Join(t.TempDir(), tc.file)
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PFX_PASSWORD_FILE", path)
			} else {
				unsetEnv(t, "PFX_PASSWORD_FILE")
			}

			_, err := Load()
			if !errors.Is(err, errEmptyPassword) {
				t.Fatalf("Load(%s) = %v, want errEmptyPassword", tc.name, err)
			}
			if !strings.HasSuffix(err.Error(), ". "+tc.remedy) {
				t.Errorf("Load(%s) error = %q, want it to end with %q", tc.name, err, tc.remedy)
			}
			summary := wantOutputSummary + ". "
			if tc.envxBlank {
				summary = wantOutputSummary + ": "
			}
			if !strings.HasPrefix(err.Error(), summary) {
				t.Errorf("Load(%s) error = %q, want it to start with %q", tc.name, err, summary)
			}
			if got := errors.Is(err, envx.ErrBlankSecret); got != tc.envxBlank {
				t.Errorf("Load(%s) error = %v carries envx.ErrBlankSecret = %v, want %v", tc.name, err, got, tc.envxBlank)
			}
		})
	}
}

// TestLoad_warns_when_the_env_password_is_padded pins the whitespace diagnostic on the
// env channel: PFX_PASSWORD is used verbatim, so the padding is part of the password
// embedded in every bundle and the WARN is the only signal an operator gets.
// TestLoad_warns_when_a_mounted_secret_password_is_padded pins the same record on the
// file channel. Serial: it swaps slog.Default().
func TestLoad_warns_when_the_env_password_is_padded(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
		wantWarn bool
	}{
		{"padded value warns", "  s3cret  ", true},
		{"clean value is quiet", "s3cret", false},
		{"inner spaces are not padding", "two words", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", tc.password)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() with PFX_PASSWORD=%q = %v, want nil", tc.password, err)
			}
			if warned := logs.CountLevel(slog.LevelWarn, paddedPasswordWarn) > 0; warned != tc.wantWarn {
				t.Errorf("Load() with PFX_PASSWORD=%q warned = %v, want %v (logs %v)",
					tc.password, warned, tc.wantWarn, logs.Messages())
			}
			if tc.wantWarn && !logs.HasAttr(paddedPasswordWarn, "source", "PFX_PASSWORD") {
				t.Errorf("padding WARN does not name the delivery channel as the env-var name an operator filters on (logs %v)", logs.Messages())
			}
		})
	}
}

// TestLoad_warns_when_a_mounted_secret_password_is_padded pins the padding WARN on
// the file channel: envx returns every byte of a nonblank file apart from at most
// one trailing line ending, so a mounted secret an editor left with a leading space
// or a trailing tab yields bundles the password without that space or tab does
// not open, with health green. Gating the WARN on the env channel must fail this
// test. The quiet cases keep it honest: one trailing LF or CRLF, which editors
// add, is not padding and must not warn. Serial: it swaps slog.Default().
func TestLoad_warns_when_a_mounted_secret_password_is_padded(t *testing.T) {
	for _, tc := range []struct {
		name         string
		contents     string
		wantPassword string
		wantWarn     bool
	}{
		{"leading and trailing spaces warn", "  s3cret  \n", "  s3cret  ", true},
		{"a trailing tab warns", "s3cret\t\n", "s3cret\t", true},
		{"the second trailing newline is padding and warns", "s3cret\n\n", "s3cret\n", true},
		{"a leading newline warns", "\ns3cret\n", "\ns3cret", true},
		{"the one trailing line ending is not padding", "s3cret\n", "s3cret", false},
		{"a CRLF line ending is not padding", "s3cret\r\n", "s3cret", false},
		{"inner spaces are not padding", "two words\n", "two words", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "pfx-password")
			if err := os.WriteFile(path, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			unsetEnv(t, "PFX_PASSWORD")
			t.Setenv("PFX_PASSWORD_FILE", path)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with PFX_PASSWORD_FILE=%q = %v, want nil: padding is a WARN, not a startup refusal", tc.contents, err)
			}
			// Asserted alongside the WARN so the two cannot drift: the record is only
			// truthful if the padding really is part of the delivered password.
			if cfg.Password.Reveal() != tc.wantPassword {
				t.Errorf("Load() with PFX_PASSWORD_FILE=%q Password = %q, want %q verbatim",
					tc.contents, cfg.Password.Reveal(), tc.wantPassword)
			}
			wantCount := 0
			if tc.wantWarn {
				wantCount = 1
			}
			if n := logs.CountLevel(slog.LevelWarn, paddedPasswordWarn); n != wantCount {
				t.Errorf("Load() with PFX_PASSWORD_FILE=%q logged %d padding WARN records, want %d (logs %v)",
					tc.contents, n, wantCount, logs.Messages())
			}
			if tc.wantWarn && !logs.HasAttr(paddedPasswordWarn, "source", "PFX_PASSWORD_FILE") {
				t.Errorf("padding WARN does not name the mounted-secret channel an operator filters on, got source=%q (logs %v)",
					mustAttr(t, logs, paddedPasswordWarn, "source"), logs.Messages())
			}
		})
	}
}

// TestLoad_uses_the_env_password_verbatim pins the contract the padding WARN only
// describes: PFX_PASSWORD is embedded in every bundle exactly as configured,
// surrounding whitespace included (the file channel's half is
// TestLoad_password_file_is_verbatim_and_takes_precedence_over_env). Serial: it
// swaps slog.Default().
func TestLoad_uses_the_env_password_verbatim(t *testing.T) {
	const padded = "  s3cret\t"
	t.Setenv("PFX_PASSWORD", padded)
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

	logs := capture.Default(t)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load() = %v, want nil", err)
	}
	if cfg.Password.Reveal() != padded {
		t.Errorf("Load() Password = %q, want %q verbatim: the whitespace is part of the password embedded in every PFX file",
			cfg.Password.Reveal(), padded)
	}
	for _, r := range logs.Records() {
		if strings.Contains(r.Message, padded) {
			t.Errorf("Load() leaked the configured password in message %q", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Key, padded) || strings.Contains(a.Value.String(), padded) {
				t.Errorf("Load() leaked the configured password in attr %s=%v on %q", a.Key, a.Value, r.Message)
			}
			return true
		})
	}
}

// TestLoad_warns_when_both_password_channels_are_set pins the ambiguity warning.
// PFX_PASSWORD_FILE wins by design, so a PFX_PASSWORD set beside it is ignored: an
// operator who edits the wrong one gets a successful startup and bundles carrying
// the other password, and only finds out when a consumer cannot open a .pfx. envx
// owns the warning (envx.secret.key_ignored, naming both variables and no value),
// for a PFX_PASSWORD set beside the file even to the empty string; this pins that
// the operator still gets it. Serial: it swaps slog.Default().
func TestLoad_warns_when_both_password_channels_are_set(t *testing.T) {
	const basename = "sentinel-output-basename"
	path := filepath.Join(t.TempDir(), basename)
	if err := os.WriteFile(path, []byte("from-file"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name, env, file string
		wantWarn        bool
	}{
		{"both set warns", "from-env", path, true},
		{"an empty PFX_PASSWORD beside the file warns", "", path, true},
		{"file only is quiet", absent, path, false},
		{"env only is quiet", "from-env", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture.Default(t)

			setUnlessAbsent(t, "PFX_PASSWORD", tc.env)
			if tc.file != "" {
				t.Setenv("PFX_PASSWORD_FILE", tc.file)
			}
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

			if _, err := Load(); err != nil {
				t.Fatalf("Load = %v, want nil", err)
			}

			want := 0
			if tc.wantWarn {
				want = 1
			}
			if got, all := keyIgnoredWarns(logs, "PFX_PASSWORD"), logs.Count(keyIgnoredWarn); got != want || all != want {
				t.Errorf("Load(env=%q file=%q) logged %d %s WARNs naming PFX_PASSWORD and PFX_PASSWORD_FILE (%d records in all), want exactly %d; log = %v",
					tc.env, tc.file, got, keyIgnoredWarn, all, want, logs.Messages())
			}
			for _, r := range logs.Records() {
				for _, needle := range []string{"from-env", "from-file", basename} {
					if strings.Contains(r.Message, needle) {
						t.Errorf("the log leaked %q in message %q", needle, r.Message)
					}
					r.Attrs(func(a slog.Attr) bool {
						if strings.Contains(a.Key, needle) || strings.Contains(a.Value.String(), needle) {
							t.Errorf("the log leaked %q in attr %s=%v on %q", needle, a.Key, a.Value, r.Message)
						}
						return true
					})
				}
			}
		})
	}
}

// keyIgnoredWarn is envx's event for a set KEY that a set KEY_FILE overrides.
const keyIgnoredWarn = "envx.secret.key_ignored"

// keyIgnoredWarns counts the keyIgnoredWarn records at WARN that name key and
// its _FILE variable on the same record.
func keyIgnoredWarns(logs *capture.Recorder, key string) int {
	n := 0
	for _, r := range logs.Records() {
		if r.Level != slog.LevelWarn || r.Message != keyIgnoredWarn {
			continue
		}
		var gotKey, gotFileKey string
		r.Attrs(func(a slog.Attr) bool {
			switch a.Key {
			case "key":
				gotKey = a.Value.String()
			case "file_key":
				gotFileKey = a.Value.String()
			}
			return true
		})
		if gotKey == key && gotFileKey == key+"_FILE" {
			n++
		}
	}
	return n
}

// TestLoad_warns_when_a_blank_file_overrides_a_configured_env_password pins the two
// WARNs an operator gets when a blank file the opt-out lets through discards a
// configured PFX_PASSWORD: envx's record that PFX_PASSWORD is ignored, and the
// blank-file record whose remedy is the file. Serial: it swaps slog.Default().
func TestLoad_warns_when_a_blank_file_overrides_a_configured_env_password(t *testing.T) {
	for _, tc := range []struct {
		name, content, env string
	}{
		{"whitespace file", "  \n\t", "from-env"},
		{"newline-only file beside an unencodable PFX_PASSWORD", "\n", "bad\U0001F600"},
		{"BOM-only file", "\ufeff", "from-env"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "blank")
			if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("PFX_PASSWORD", tc.env)
			t.Setenv("PFX_PASSWORD_FILE", path)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load(%s, opt-out) = %v, want nil", tc.name, err)
			}
			if got := cfg.Password.Reveal(); got != "" {
				t.Fatalf("Load(%s) Password = %q, want empty: a blank file must never fall back to PFX_PASSWORD", tc.name, got)
			}
			if n := logs.CountLevel(slog.LevelWarn, keyIgnoredWarn); n != 1 {
				t.Errorf("Load(%s, opt-out, PFX_PASSWORD set) logged %d WARN records matching %q, want exactly 1: "+
					"it is what tells the operator the configured password was discarded (logs %v)",
					tc.name, n, keyIgnoredWarn, logs.Messages())
			}
			const blankFileWarn = "PFX_PASSWORD_FILE is blank"
			if !logs.AttrContains(blankFileWarn, "remediation", "write the secret into the mounted file") {
				t.Errorf("Load(%s, opt-out) %q WARN does not send the operator to the file (logs %v)", tc.name, blankFileWarn, logs.Messages())
			}
		})
	}
}

// TestLoad_refused_password_file_never_falls_back_to_PFX_PASSWORD pins that a file
// that stops startup is refused, never replaced by the working PFX_PASSWORD beside
// it: the file channel is authoritative. The opt-out lets a blank file through as
// the empty password (the test above), never an unencodable one, so each
// unencodable file is refused with the opt-out set too.
func TestLoad_refused_password_file_never_falls_back_to_PFX_PASSWORD(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		cause         error
	}{
		{"blank file", "\n", errEmptyPassword},
		{"BOM file", "\ufeff", errEmptyPassword},
		{"Hangul filler file", "\u3164", errEmptyPassword},
		{"unencodable file", "pw-\U0001F600", errUnencodablePassword},
		{"U+110BD file", "\U000110BD", errUnencodablePassword},
		{"U+13430 file", "\U00013430", errUnencodablePassword},
	} {
		blank := tc.cause == errEmptyPassword
		optouts := []string{absent}
		if !blank {
			optouts = append(optouts, "true")
		}
		for _, optout := range optouts {
			t.Run(tc.name+", PFX_ALLOW_EMPTY_PASSWORD "+optout, func(t *testing.T) {
				path := filepath.Join(t.TempDir(), "pfx")
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("PFX_PASSWORD", "a-real-password")
				t.Setenv("PFX_PASSWORD_FILE", path)
				setUnlessAbsent(t, "PFX_ALLOW_EMPTY_PASSWORD", optout)

				_, err := Load()
				if !errors.Is(err, tc.cause) {
					t.Fatalf("Load(%s, PFX_PASSWORD set) = %v, want errors.Is(..., %v)", tc.name, err, tc.cause)
				}
				if errors.Is(err, envx.ErrBlankSecret) != blank || (blank && errors.Is(err, errUnencodablePassword)) || (!blank && errors.Is(err, errEmptyPassword)) {
					t.Errorf("Load(%s) = %v, want the %v refusal alone, carrying envx.ErrBlankSecret only for a blank file", tc.name, err, tc.cause)
				}
			})
		}
	}
}

// TestLoad_missing_password_file_keeps_the_not_exist_cause pins the error chain
// of a missing secret file on both password pairs, beside a usable competing
// environment value: the refusal stays classified as unreadable, keeps
// fs.ErrNotExist reachable for errors.Is, holds no *fs.PathError (whose Path
// field is the operator's KEY_FILE value), and names both variables but never
// the file. Serial: it uses t.Setenv.
func TestLoad_missing_password_file_keeps_the_not_exist_cause(t *testing.T) {
	const basename = "distinct-missing-secret-basename"
	for _, pair := range []struct{ key, file string }{
		{"PFX_PASSWORD", "PFX_PASSWORD_FILE"},
		{"INPUT_PFX_PASSWORD", "INPUT_PFX_PASSWORD_FILE"},
	} {
		t.Run(pair.file, func(t *testing.T) {
			// The input pair is resolved after the required output one.
			t.Setenv("PFX_PASSWORD", "output-password")
			t.Setenv(pair.key, "a-usable-password")
			t.Setenv(pair.file, filepath.Join(t.TempDir(), basename))

			_, err := Load()
			if !errors.Is(err, envx.ErrSecretFileUnreadable) || !errors.Is(err, fs.ErrNotExist) {
				t.Fatalf("Load(missing %s) = %v, want errors.Is for both envx.ErrSecretFileUnreadable and fs.ErrNotExist", pair.file, err)
			}
			// The errno this platform returns for the same missing file, so the
			// check holds wherever the suite runs.
			_, openErr := os.Open(os.Getenv(pair.file))
			wantErrno, ok := errors.AsType[syscall.Errno](openErr)
			if !ok {
				t.Fatalf("setup: os.Open(missing fixture) = %v, want a syscall.Errno in its chain", openErr)
			}
			if gotErrno, ok := errors.AsType[syscall.Errno](err); !ok || gotErrno != wantErrno {
				t.Errorf("Load(missing %s) = %v, want the syscall.Errno %d (%v) os.Open returns kept in the chain", pair.file, err, wantErrno, wantErrno)
			}
			if pathErr, ok := errors.AsType[*fs.PathError](err); ok {
				t.Errorf("Load(missing %s) error chain holds a *fs.PathError with Path %q, which carries the operator's path", pair.file, pathErr.Path)
			}
			if msg := err.Error(); !strings.Contains(msg, "secret "+pair.key+" from "+pair.file) || strings.Contains(msg, basename) {
				t.Errorf("Load(missing %s) = %q, want it to name %s and %s and omit the file name %q", pair.file, msg, pair.key, pair.file, basename)
			}
		})
	}
}

// TestLoad_wires_output_lifecycle pins the OUTPUT_LIFECYCLE knob end to end:
// Load must carry the parsed mode into Config.Lifecycle (nothing else reads the
// env var, so a dropped assignment would silently revert every deployment to
// warn and leave orphaned .pfx files behind forever), and an unrecognised value
// must warn while still starting. Serial: it swaps slog.Default().
func TestLoad_wires_output_lifecycle(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		want     outputpolicy.Lifecycle
		wantWarn bool
	}{
		{"unset defaults to warn", "", outputpolicy.LifecycleWarn, false},
		{"explicit warn", "warn", outputpolicy.LifecycleWarn, false},
		{"sync is wired through", "sync", outputpolicy.LifecycleSync, false},
		{"keep is wired through", "keep", outputpolicy.LifecycleKeep, false},
		{"padded mixed case is normalised", "  SyNc  ", outputpolicy.LifecycleSync, false},
		{"unknown value warns and falls back to warn", "delete", outputpolicy.LifecycleWarn, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("OUTPUT_LIFECYCLE", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with OUTPUT_LIFECYCLE=%q = %v, want nil (an unknown value must not fail startup)", tc.raw, err)
			}
			if cfg.Lifecycle != tc.want {
				t.Errorf("Load() with OUTPUT_LIFECYCLE=%q Lifecycle = %q, want %q", tc.raw, cfg.Lifecycle, tc.want)
			}
			warned := logs.CountLevel(slog.LevelWarn, "unknown OUTPUT_LIFECYCLE") > 0
			if warned != tc.wantWarn {
				t.Errorf("Load() with OUTPUT_LIFECYCLE=%q warned = %v, want %v (log: %v)", tc.raw, warned, tc.wantWarn, logs.Messages())
			}
			if tc.wantWarn {
				assertValueOmitted(t, logs, "unknown OUTPUT_LIFECYCLE", tc.raw)
			}
			// The message says only "using the default", so these two attrs are the
			// record's only statement of the effective mode and the accepted set.
			// Removing either, or sourcing a stale list, keeps every assertion above
			// green while the operator loses the actionable half.
			if tc.wantWarn && !logs.HasAttr("unknown OUTPUT_LIFECYCLE", "using", string(tc.want)) {
				t.Errorf("Load() with OUTPUT_LIFECYCLE=%q WARN does not name the effective mode %q (logs %v)", tc.raw, tc.want, logs.Messages())
			}
			if tc.wantWarn && !logs.HasAttr("unknown OUTPUT_LIFECYCLE", "expected", "[warn sync keep]") {
				t.Errorf("Load() with OUTPUT_LIFECYCLE=%q WARN does not list every accepted mode (logs %v)", tc.raw, logs.Messages())
			}
		})
	}
}

// TestLoad_wires_output_file_mode pins OUTPUT_FILE_MODE end to end: Load carries
// the parsed mode into Config.FileMode, and a value outside the two spellings
// warns, names the mode in effect and the accepted ones, never echoes the value,
// and keeps the files owner-only while still starting. Serial: it swaps
// slog.Default().
func TestLoad_wires_output_file_mode(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		want     outputpolicy.FileMode
		wantWarn bool
	}{
		{"unset defaults to owner-only", "", outputpolicy.FileModeOwner, false},
		{"explicit 0600", "0600", outputpolicy.FileModeOwner, false},
		{"0640 is wired through", "0640", outputpolicy.FileModeGroup, false},
		{"a wider mode warns and stays owner-only", "0644", outputpolicy.FileModeOwner, true},
		{"another spelling of 0640 warns and stays owner-only", "640", outputpolicy.FileModeOwner, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("OUTPUT_FILE_MODE", tc.raw)
			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() with OUTPUT_FILE_MODE=%q = %v, want nil (an unknown value must not fail startup)", tc.raw, err)
			}
			if cfg.FileMode != tc.want {
				t.Errorf("Load() with OUTPUT_FILE_MODE=%q FileMode = %q, want %q", tc.raw, cfg.FileMode, tc.want)
			}
			const msg = "unknown OUTPUT_FILE_MODE, using the default"
			if warned := logs.CountLevel(slog.LevelWarn, msg); warned != map[bool]int{true: 1, false: 0}[tc.wantWarn] {
				t.Errorf("Load() with OUTPUT_FILE_MODE=%q logged %d WARNs %q, want %v (log: %v)", tc.raw, warned, msg, tc.wantWarn, logs.Messages())
			}
			if !tc.wantWarn {
				return
			}
			assertValueOmitted(t, logs, msg, tc.raw)
			if !logs.HasAttr(msg, "using", "0600") {
				t.Errorf("Load() with OUTPUT_FILE_MODE=%q WARN does not name the mode in effect, 0600 (logs %v)", tc.raw, logs.Messages())
			}
			if !logs.HasAttr(msg, "expected", "[0600 0640]") {
				t.Errorf("Load() with OUTPUT_FILE_MODE=%q WARN does not list both accepted modes (logs %v)", tc.raw, logs.Messages())
			}
		})
	}
}

// TestLoad_unencodable_secret_file_names_the_file_channel pins the half of the
// refusal that actually redirects the operator: when the rejected secret came
// from the mounted file, the error must name PFX_PASSWORD_FILE, because the
// file-wins rule means editing PFX_PASSWORD would change nothing. The secret
// value itself must stay out of the startup log.
func TestLoad_unencodable_secret_file_names_the_file_channel(t *testing.T) {
	const secret = "pw-\U0001F600"
	path := filepath.Join(t.TempDir(), "pfx-password")
	if err := os.WriteFile(path, []byte(secret), 0o600); err != nil {
		t.Fatal(err)
	}
	unsetEnv(t, "PFX_PASSWORD")
	t.Setenv("PFX_PASSWORD_FILE", path)
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")

	_, err := Load()
	if !errors.Is(err, errUnencodablePassword) {
		t.Fatalf("Load(unencodable secret file) = %v, want errUnencodablePassword", err)
	}
	if !strings.Contains(err.Error(), "supplied via PFX_PASSWORD_FILE") {
		t.Errorf("Load(unencodable secret file) = %v, want it to name PFX_PASSWORD_FILE, not the ignored env variable", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Errorf("Load(unencodable secret file) leaked the secret into %q", err.Error())
	}
}

// TestFallbackInterval_agrees_with_the_interval_Load_reports pins the one source
// behind the health-marker freshness deadline: main derives the probe's max age
// from cfg.FallbackInterval, and the `health` subcommand from FallbackInterval(),
// which exists so the probe need not load a full Config. A divergence would make
// the deadline describe a cadence the watch loop does not run, so every parse
// class is exercised, the clamp and repair arms included. Serial: it mutates the
// environment and swaps slog.Default().
func TestFallbackInterval_agrees_with_the_interval_Load_reports(t *testing.T) {
	for _, raw := range []string{
		"", "   ", "abc", "-1", "00", "12", "87600", "87601",
		"999999999999999999999999999999", "0", "false", " FALSE ",
	} {
		t.Run(strconv.Quote(raw), func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("FALLBACK_SCAN_HOURS", raw)

			capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if got := FallbackInterval(); got != cfg.FallbackInterval {
				t.Errorf("FallbackInterval() = %v but Load() reported FallbackInterval = %v for FALLBACK_SCAN_HOURS=%q: "+
					"the health probe's freshness deadline is 3x this value, so a divergence either restarts a healthy container or never fires",
					got, cfg.FallbackInterval, raw)
			}
		})
	}
}

// TestLoad_refuses_a_default_ignorable_password_on_both_channels pins the guard on
// both channels for a value made only of White_Space or Default_Ignorable_Code_Point
// characters, such as a byte-order mark, a zero-width space or a Hangul filler:
// envx refuses it as blank, so the PFX_ALLOW_EMPTY_PASSWORD opt-out governs it, and
// under the opt-out it is the empty password. A supplementary one is also
// unencodable by PKCS#12, but the blank refusal comes first, because its remedy,
// the opt-out, resolves it. Serial: it mutates env and slog.Default.
func TestLoad_refuses_a_default_ignorable_password_on_both_channels(t *testing.T) {
	for _, tc := range []struct {
		name     string
		password string
	}{
		{"a byte-order mark", "\ufeff"},
		{"a zero-width space", "\u200b"},
		{"a soft hyphen", "\u00ad"},
		{"a byte-order mark beside whitespace", "\ufeff \t"},
		{"a supplementary variation selector", "\U000E0100"},
		{"a Hangul filler", "\u3164"},
		{"a Hangul filler beside whitespace", "\u3164 \t"},
		{"a supplementary default-ignorable code point", "\U000E01F0"},
	} {
		for _, ch := range []struct {
			channel  string
			optout   string
			wantErr  bool
			wantName string
		}{
			{"PFX_PASSWORD", "", true, "env without the opt-out is refused"},
			{"PFX_PASSWORD", "true", false, "env with the opt-out starts"},
			{"PFX_PASSWORD_FILE", "", true, "file without the opt-out is refused"},
			{"PFX_PASSWORD_FILE", "true", false, "file with the opt-out starts"},
		} {
			t.Run(tc.name+": "+ch.wantName, func(t *testing.T) {
				setPasswordChannel(t, ch.channel, tc.password)
				t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", ch.optout)

				logs := capture.Default(t)

				cfg, err := Load()
				if ch.wantErr {
					if !errors.Is(err, errEmptyPassword) || errors.Is(err, errUnencodablePassword) {
						t.Fatalf("Load(%s=%q) = %v, want errEmptyPassword: a default-ignorable value is blank, so the opt-out must govern it",
							ch.channel, tc.password, err)
					}
					if !errors.Is(err, envx.ErrBlankSecret) {
						t.Errorf("Load(%s=%q) = %v, want it to carry envx.ErrBlankSecret: envx's rule is the one blank check", ch.channel, tc.password, err)
					}
					return
				}
				if err != nil {
					t.Fatalf("Load(%s=%q, opt-out) = %v, want nil", ch.channel, tc.password, err)
				}
				if cfg.Password.Reveal() != "" || cfg.PasswordStatus != passwordEmpty {
					t.Errorf("Load(%s=%q, opt-out) password %q, status %q; want the empty password",
						ch.channel, tc.password, cfg.Password.Reveal(), cfg.PasswordStatus)
				}
				blankWarn := ch.channel + " is blank; starting with an empty PFX password"
				if n := logs.CountLevel(slog.LevelWarn, blankWarn); n != 1 {
					t.Errorf("Load(%s=%q, opt-out) logged %d WARN records matching %q, want exactly 1 (logs %v)",
						ch.channel, tc.password, n, blankWarn, logs.Messages())
				}
				if logs.Contains("PFX password configured") {
					t.Errorf("Load(%s=%q, opt-out) logged the configured-secret INFO for a blank value (logs %v)",
						ch.channel, tc.password, logs.Messages())
				}
			})
		}
	}
}

// TestLoad_keeps_a_format_character_password_outside_the_blank_class pins the
// edge of the blank class: Default_Ignorable_Code_Point leaves out U+0600 (a
// Prepended_Concatenation_Mark) and U+FFF9 to U+FFFB (interlinear annotation
// controls), so a value of them alone, or beside a Hangul filler, is a real
// password on both channels, with or without the opt-out. Serial: it mutates env.
func TestLoad_keeps_a_format_character_password_outside_the_blank_class(t *testing.T) {
	for _, password := range []string{"\u0600", "\u0600\u3164", "\ufff9", "\ufffa", "\ufffb", "\ufff9\ufffa\ufffb\u3164"} {
		for _, channel := range []string{"PFX_PASSWORD", "PFX_PASSWORD_FILE"} {
			for _, optout := range []string{"", "true"} {
				t.Run(strconv.QuoteToASCII(password)+" "+channel+" opt-out "+strconv.Quote(optout), func(t *testing.T) {
					setPasswordChannel(t, channel, password)
					t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", optout)

					cfg, err := Load()
					if err != nil {
						t.Fatalf("Load(%s=%q) = %v, want nil", channel, password, err)
					}
					if cfg.Password.Reveal() != password || cfg.PasswordStatus != passwordConfigured {
						t.Errorf("Load(%s=%q) password %q, status %q; want the value kept as configured",
							channel, password, cfg.Password.Reveal(), cfg.PasswordStatus)
					}
				})
			}
		}
	}
}

// TestLoad_refuses_a_supplementary_format_password_as_unencodable pins the
// other edge: U+110BD (a Prepended_Concatenation_Mark) and U+13430 (an Egyptian
// hieroglyph format control) are outside the blank class and outside the BMP,
// so a value of either alone meets PKCS#12's encoding refusal on both channels,
// with or without the opt-out, and never the blank refusal. Serial: it mutates
// env.
func TestLoad_refuses_a_supplementary_format_password_as_unencodable(t *testing.T) {
	for _, password := range []string{"\U000110BD", "\U00013430"} {
		for _, channel := range []string{"PFX_PASSWORD", "PFX_PASSWORD_FILE"} {
			for _, optout := range []string{"", "true"} {
				t.Run(strconv.QuoteToASCII(password)+" "+channel+" opt-out "+strconv.Quote(optout), func(t *testing.T) {
					setPasswordChannel(t, channel, password)
					t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", optout)

					_, err := Load()
					if !errors.Is(err, errUnencodablePassword) || errors.Is(err, errEmptyPassword) || errors.Is(err, envx.ErrBlankSecret) {
						t.Fatalf("Load(%s=%q, opt-out %q) = %v, want errUnencodablePassword alone: the value is not blank, and PKCS#12 carries no rune outside the BMP",
							channel, password, optout, err)
					}
					if !strings.HasSuffix(err.Error(), "supplied via "+channel) {
						t.Errorf("Load(%s=%q) = %v, want the refusal to name %s", channel, password, err, channel)
					}
				})
			}
		}
	}
}

// paddedPasswordWarn is the message substring of the leading/trailing-whitespace
// WARN, which fires for a padded PFX_PASSWORD and a padded PFX_PASSWORD_FILE alike
// and names the channel in its "source" attribute.
const paddedPasswordWarn = "the PFX password has leading or trailing whitespace"

// setPasswordChannel configures the PFX password through exactly one delivery
// channel and unsets the other (both, for ""), so a test can assert that both
// channels reach the same decision. The file channel writes the bytes as given
// and adds no line ending; envx removes at most one final LF or CRLF from an
// accepted value.
func setPasswordChannel(t *testing.T, channel, password string) {
	t.Helper()
	switch channel {
	case "PFX_PASSWORD":
		unsetEnv(t, "PFX_PASSWORD_FILE")
		t.Setenv("PFX_PASSWORD", password)
	case "PFX_PASSWORD_FILE":
		path := filepath.Join(t.TempDir(), "pfx-password")
		if err := os.WriteFile(path, []byte(password), 0o600); err != nil {
			t.Fatal(err)
		}
		unsetEnv(t, "PFX_PASSWORD")
		t.Setenv("PFX_PASSWORD_FILE", path)
	case "":
		unsetEnv(t, "PFX_PASSWORD")
		unsetEnv(t, "PFX_PASSWORD_FILE")
	default:
		t.Fatalf("unknown password channel %q", channel)
	}
}

// TestLoad_opt_out_status_and_warnings_describe_each_password pins, under the
// PFX_ALLOW_EMPTY_PASSWORD opt-out and on both delivery channels, that the
// password and status Config reports and the WARN set Load emits describe the
// same password. The absent records matter as much as the present ones: a blank
// password must not also produce the generic empty record, an unset one must
// not produce a blank record, and a configured one only the padding WARN, when
// padded. Serial: it mutates env and slog.Default.
func TestLoad_opt_out_status_and_warnings_describe_each_password(t *testing.T) {
	const (
		emptyWarn     = "PFX_PASSWORD is empty"
		blankEnvWarn  = "PFX_PASSWORD is blank"
		blankFileWarn = "PFX_PASSWORD_FILE is blank"
	)
	// Every operator-facing WARN this test reasons about. Each case names the
	// ones that must appear; every other one must not.
	all := []string{emptyWarn, blankEnvWarn, blankFileWarn, paddedPasswordWarn}

	for _, tc := range []struct {
		name         string
		channel      string
		password     string
		wantPassword string
		wantStatus   passwordStatus
		wantWarns    []string
	}{
		{"unset", "", "", "", passwordEmpty, []string{emptyWarn}},
		{"env empty", "PFX_PASSWORD", "", "", passwordEmpty, []string{blankEnvWarn}},
		{"env whitespace", "PFX_PASSWORD", " \t", "", passwordEmpty, []string{blankEnvWarn}},
		{"env BOM", "PFX_PASSWORD", "\ufeff", "", passwordEmpty, []string{blankEnvWarn}},
		{"env Hangul filler", "PFX_PASSWORD", "\u3164", "", passwordEmpty, []string{blankEnvWarn}},
		{"env configured", "PFX_PASSWORD", "hunter2", "hunter2", passwordConfigured, nil},
		{"env padded", "PFX_PASSWORD", " hunter2 ", " hunter2 ", passwordConfigured, []string{paddedPasswordWarn}},
		{"file empty", "PFX_PASSWORD_FILE", "", "", passwordEmpty, []string{blankFileWarn}},
		{"file whitespace", "PFX_PASSWORD_FILE", "  \n", "", passwordEmpty, []string{blankFileWarn}},
		{"file zero-width space", "PFX_PASSWORD_FILE", "\u200b", "", passwordEmpty, []string{blankFileWarn}},
		{"file Hangul filler", "PFX_PASSWORD_FILE", "\u3164", "", passwordEmpty, []string{blankFileWarn}},
		{"file configured", "PFX_PASSWORD_FILE", "hunter2\n", "hunter2", passwordConfigured, nil},
		{"file padded", "PFX_PASSWORD_FILE", "\thunter2\n", "\thunter2", passwordConfigured, []string{paddedPasswordWarn}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			setPasswordChannel(t, tc.channel, tc.password)
			t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "true")

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.PasswordStatus != tc.wantStatus {
				t.Errorf("Load(%s=%q) status = %q, want %q", tc.channel, tc.password, cfg.PasswordStatus, tc.wantStatus)
			}
			if got := cfg.Password.Reveal(); got != tc.wantPassword {
				t.Errorf("Load(%s=%q) password = %q, want %q", tc.channel, tc.password, got, tc.wantPassword)
			}
			for _, msg := range all {
				want := 0
				if slices.Contains(tc.wantWarns, msg) {
					want = 1
				}
				if got := logs.CountLevel(slog.LevelWarn, msg); got != want {
					t.Errorf("Load(%s=%q, status %q) logged %d WARN records matching %q, want %d: the WARN set must describe the password the status reports (logs %v)",
						tc.channel, tc.password, tc.wantStatus, got, msg, want, logs.Messages())
				}
			}
			// A configured file password is reported at INFO.
			if tc.wantStatus == passwordConfigured && tc.channel == "PFX_PASSWORD_FILE" &&
				logs.CountLevel(slog.LevelInfo, "PFX password configured") != 1 {
				t.Errorf("Load(%s=%q) did not report the configured mounted secret at INFO (logs %v)",
					tc.channel, tc.password, logs.Messages())
			}
		})
	}
}

// TestParseMaxScanEntries pins the derived scan budget for every shape of
// MAX_SCAN_ENTRIES, and — alongside each value — the repair classification Load
// turns into a diagnostic. The two travel together so a value can never change
// class without this table saying so.
func TestParseMaxScanEntries(t *testing.T) {
	for _, tc := range []struct {
		name       string
		val        string
		want       int
		wantRepair scanEntriesRepair
	}{
		{"empty uses default", "", scanbudget.Default, scanEntriesAccepted},
		{"whitespace uses default", "   ", scanbudget.Default, scanEntriesAccepted},
		{"valid", "5000", 5000, scanEntriesAccepted},
		{"padded valid", "  5000  ", 5000, scanEntriesAccepted},
		// 1 is the smallest usable budget: a tree with a single entry still scans.
		{"one is usable", "1", 1, scanEntriesAccepted},
		{"at ceiling unclamped", "200000", scanbudget.Ceiling, scanEntriesAccepted},
		{"one above ceiling clamped", "200001", scanbudget.Ceiling, scanEntriesClamped},
		{"far above ceiling clamped", "10000000", scanbudget.Ceiling, scanEntriesClamped},
		// A valid decimal too large for int is still a positive above-ceiling
		// value, so it clamps rather than falling through to the default.
		{"beyond int64 clamped", "999999999999999999999999999999", scanbudget.Ceiling, scanEntriesClamped},
		{"signed beyond int64 clamped", "+999999999999999999999999999999", scanbudget.Ceiling, scanEntriesClamped},
		// strconv reports ErrRange once the digit prefix overflows even when junk
		// follows, so a malformed value must stay malformed instead of being
		// mistaken for an above-ceiling number.
		{"overflowing prefix with junk", "999999999999999999999999999999x", scanbudget.Default, scanEntriesInvalid},
		{"non-numeric", "abc", scanbudget.Default, scanEntriesInvalid},
		// There is deliberately no disable spelling: "0" and "false" are unusable
		// input, not an opt-out, because a scan with no entry budget is the
		// exhaustion path the ceiling exists to close.
		{"zero is not a disable value", "0", scanbudget.Default, scanEntriesInvalid},
		{"padded zero is not a disable value", " 0 ", scanbudget.Default, scanEntriesInvalid},
		{"false is not a disable value", "false", scanbudget.Default, scanEntriesInvalid},
		{"negative uses default", "-1", scanbudget.Default, scanEntriesInvalid},
		{"beyond negative int64 uses default", "-999999999999999999999999999999", scanbudget.Default, scanEntriesInvalid},
		{"a decimal fraction is invalid", "1.5", scanbudget.Default, scanEntriesInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, repair := parseMaxScanEntries(tc.val)
			if got != tc.want {
				t.Errorf("parseMaxScanEntries(%q) = %d, want %d", tc.val, got, tc.want)
			}
			if repair != tc.wantRepair {
				t.Errorf("parseMaxScanEntries(%q) repair = %s, want %s",
					tc.val, scanRepairName(repair), scanRepairName(tc.wantRepair))
			}
		})
	}
}

// scanRepairName renders a scanEntriesRepair for a test failure message.
// Test-local for the same reason repairName is: the production diagnostics are
// message-per-case rather than formatted from the enum.
func scanRepairName(r scanEntriesRepair) string {
	switch r {
	case scanEntriesAccepted:
		return "scanEntriesAccepted"
	case scanEntriesInvalid:
		return "scanEntriesInvalid"
	case scanEntriesClamped:
		return "scanEntriesClamped"
	}
	return "scanEntriesRepair(" + strconv.Itoa(int(r)) + ")"
}

// TestLoad_warns_when_the_scan_entry_budget_is_repaired pins the two repair
// diagnostics at their only home. Both values are silently repaired, so the WARN
// naming the setting is the operator's only way to tell an intended budget
// from a default or a clamp. Message text, level and attribute keys are asserted
// verbatim: an operator's grep keys on them. Exactly one record per process start.
// slog.Default is process-global, so this test must not run in parallel.
func TestLoad_warns_when_the_scan_entry_budget_is_repaired(t *testing.T) {
	for _, tc := range []struct {
		name     string
		raw      string
		message  string
		attrKey  string
		attrWant string
	}{
		{
			name: "invalid value uses default", raw: "abc",
			message: "invalid MAX_SCAN_ENTRIES, using default", attrKey: "default", attrWant: "10000",
		},
		{
			name: "zero is not a disable value", raw: "0",
			message: "invalid MAX_SCAN_ENTRIES, using default", attrKey: "default", attrWant: "10000",
		},
		{
			name: "excessive value is clamped", raw: "200001",
			message: "MAX_SCAN_ENTRIES too large, clamping", attrKey: "max_entries", attrWant: "200000",
		},
		{
			name: "padded invalid value uses default", raw: " abc\t",
			message: "invalid MAX_SCAN_ENTRIES, using default", attrKey: "default", attrWant: "10000",
		},
		{
			name: "padded excessive value is clamped", raw: " 200001 ",
			message: "MAX_SCAN_ENTRIES too large, clamping", attrKey: "max_entries", attrWant: "200000",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("MAX_SCAN_ENTRIES", tc.raw)

			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil: an unusable MAX_SCAN_ENTRIES is repaired, not a startup refusal", err)
			}
			if n := logs.CountLevel(slog.LevelWarn, tc.message); n != 1 {
				t.Errorf("Load() with MAX_SCAN_ENTRIES=%q logged %d WARN records matching %q, want exactly 1 (logs %v)",
					tc.raw, n, tc.message, logs.Messages())
			}
			if n := logs.CountExact(tc.message); n != 1 {
				t.Errorf("Load() with MAX_SCAN_ENTRIES=%q logged %d records with the exact message %q, want 1 (logs %v)",
					tc.raw, n, tc.message, logs.Messages())
			}
			assertValueOmitted(t, logs, tc.message, tc.raw)
			if !logs.HasAttr(capture.Message(tc.message), capture.AttrName(tc.attrKey), tc.attrWant) {
				t.Errorf("Load() with MAX_SCAN_ENTRIES=%q WARN %q = %q, want %q=%q (logs %v)",
					tc.raw, tc.attrKey, mustAttr(t, logs, tc.message, tc.attrKey), tc.attrKey, tc.attrWant, logs.Messages())
			}
			// The value the scanner will use must agree with the record that
			// explains the repair, or the log describes a budget nothing enforces.
			wantLimit, _ := maxScanEntriesFromEnv()
			if cfg.MaxScanEntries != wantLimit {
				t.Errorf("Load().MaxScanEntries = %d, want %d", cfg.MaxScanEntries, wantLimit)
			}
		})
	}
}

// TestLoad_scan_entry_default_warn_names_the_accepted_range pins the one attribute
// that answers the question an operator who wrote MAX_SCAN_ENTRIES=0 actually has:
// the WARN's "expected" text states the usable range AND that no value disables the
// budget. The sibling PFX_ENCODER and OUTPUT_LIFECYCLE warnings both have their
// "expected" attribute pinned; this one did not, so dropping it would leave the
// operator with a rejected value, a substituted default, and nothing saying that
// "0"/"false" are not opt-outs here. Serial: it mutates env and slog.Default.
func TestLoad_scan_entry_default_warn_names_the_accepted_range(t *testing.T) {
	t.Setenv("PFX_PASSWORD", "pw")
	t.Setenv("MAX_SCAN_ENTRIES", "0")

	logs := capture.Default(t)

	if _, err := Load(); err != nil {
		t.Fatalf("Load() = %v, want nil: an unusable MAX_SCAN_ENTRIES is repaired, not a startup refusal", err)
	}
	const msg = "invalid MAX_SCAN_ENTRIES, using default"
	const want = "a whole number of entries between 1 and 200000 (there is no value that disables the budget)"
	if !logs.HasAttr(msg, "expected", want) {
		t.Errorf("Load() with MAX_SCAN_ENTRIES=0 WARN expected = %q, want %q: nothing else tells an operator that no value disables the budget (logs %v)",
			mustAttr(t, logs, msg, "expected"), want, logs.Messages())
	}
}

// TestLoad_does_not_repair_a_usable_scan_entry_budget keeps the invalid-value and
// clamp diagnostics off accepted values: an operator running the default, or an
// explicit in-range budget, must see no record about MAX_SCAN_ENTRIES at all.
func TestLoad_does_not_repair_a_usable_scan_entry_budget(t *testing.T) {
	for _, raw := range []string{"", "   ", "1", "5000", "  5000 ", "200000"} {
		t.Run(raw, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv("MAX_SCAN_ENTRIES", raw)

			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			for _, unwanted := range []string{
				"invalid MAX_SCAN_ENTRIES, using default",
				"MAX_SCAN_ENTRIES too large, clamping",
			} {
				if n := logs.Count(unwanted); n != 0 {
					t.Errorf("Load() with MAX_SCAN_ENTRIES=%q logged %d records matching %q, want none (logs %v)",
						raw, n, unwanted, logs.Messages())
				}
			}
		})
	}
}
