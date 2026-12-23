package config

import (
	"errors"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/scanbudget"
	"github.com/cplieger/go/envx/v3"
	"pgregory.net/rapid"
)

// TestParseFallbackInterval_permitted_cadence_and_padding_invariant pins the
// properties of the FALLBACK_SCAN_HOURS parser over arbitrary env values:
// surrounding whitespace can never change the decision, every accepted value
// is "disabled", the default, or a whole number of hours inside the overflow
// ceiling, and the repair classification always agrees with the value derived
// (a clamp reports the ceiling, an invalid value reports the default).
func TestParseFallbackInterval_permitted_cadence_and_padding_invariant(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		// A plain rapid.String() generator almost never produces the values that
		// decide this parser ("0", "false", a numeric string), so the interesting
		// inputs are drawn explicitly alongside arbitrary text.
		v := rapid.OneOf(
			rapid.SampledFrom([]string{"", " ", "0", "00", "+0", "false", "FALSE", "-1", "1", "6", "12", "87600", "87601"}),
			rapid.StringMatching(`[ \t]*[-+]?[0-9]{0,7}[ \t]*`),
			rapid.String(),
		).Draw(t, "env_value")
		got, repair := parseFallbackInterval(v)

		// Surrounding whitespace is trimmed, so padding can never change the
		// decision: a padded "0" still disables, a padded number still parses,
		// and a padded blank still takes the default.
		padded, paddedRepair := parseFallbackInterval(" \t" + v + "\n ")
		if padded != got || paddedRepair != repair {
			t.Errorf("parseFallbackInterval(%q) = %v/%d but padded variant = %v/%d, want padding-invariant",
				v, got, repair, padded, paddedRepair)
		}

		// Every accepted value is either "disabled", the default, or a whole
		// number of hours no greater than the 10-year overflow ceiling.
		switch {
		case got == 0 || got == defaultFallbackInterval:
		case got > 0 && got <= 87600*time.Hour && got%time.Hour == 0:
		default:
			t.Errorf("parseFallbackInterval(%q) = %v, want 0, %v, or whole hours in (0, 87600h]", v, got, defaultFallbackInterval)
		}

		// The classification Load turns into a WARN must describe the value the
		// parse actually derived, or the operator reads a message about a repair
		// that did not happen.
		switch repair {
		case fallbackClamped:
			if got != maxFallbackHours*time.Hour {
				t.Errorf("parseFallbackInterval(%q) reported a clamp but returned %v, want %v",
					v, got, maxFallbackHours*time.Hour)
			}
		case fallbackInvalid:
			if got != defaultFallbackInterval {
				t.Errorf("parseFallbackInterval(%q) reported an invalid value but returned %v, want %v",
					v, got, defaultFallbackInterval)
			}
		case fallbackAccepted:
		default:
			t.Errorf("parseFallbackInterval(%q) reported an unknown repair kind %d", v, repair)
		}
	})
}

// TestParseFallbackInterval_scales_linearly_with_the_configured_hours anchors the
// derived cadence to the configured number across the whole accepted range: the
// invariant property above accepts any whole-hour value, so a parse that rounded,
// floored or drifted by an hour would pass it. The unit comes from
// parseFallbackInterval("1"), so this tests linearity instead of restating the
// conversion; TestParseFallbackInterval pins the one-hour anchor itself.
func TestParseFallbackInterval_scales_linearly_with_the_configured_hours(t *testing.T) {
	unit, unitRepair := parseFallbackInterval("1")
	if unitRepair != fallbackAccepted || unit <= 0 {
		t.Fatalf("parseFallbackInterval(%q) = %v/%s, want an accepted positive unit cadence",
			"1", unit, repairName(unitRepair))
	}
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, maxFallbackHours).Draw(t, "hours")
		raw := strconv.Itoa(n)
		got, repair := parseFallbackInterval(raw)
		if repair != fallbackAccepted {
			t.Fatalf("parseFallbackInterval(%q) repair = %s, want fallbackAccepted: every whole number of hours up to the ceiling is usable as configured",
				raw, repairName(repair))
		}
		if want := time.Duration(n) * unit; got != want {
			t.Errorf("parseFallbackInterval(%q) = %v, want %v (%d x the one-hour cadence)", raw, got, want, n)
		}
	})
}

// TestParseFallbackInterval_clamps_every_value_above_the_ceiling covers the clamp
// arm over the whole above-ceiling range rather than at the three values the tables
// name. The ceiling exists so time.Duration(n)*time.Hour cannot overflow int64, and
// the largest in-range value any table uses (1000000) does not overflow, so nothing
// currently exercises the guard at a value that would. A wrapped cadence is a
// fallback rescan that fires immediately or never while startup logs a clean
// interval, so the arm has to hold for every value a deployment can write.
func TestParseFallbackInterval_clamps_every_value_above_the_ceiling(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.Int64Range(maxFallbackHours+1, math.MaxInt64).Draw(t, "hours")
		raw := strconv.FormatInt(n, 10)
		got, repair := parseFallbackInterval(raw)
		if repair != fallbackClamped || got != maxFallbackHours*time.Hour {
			t.Errorf("parseFallbackInterval(%q) = %v/%s, want %v/fallbackClamped: an above-ceiling cadence must clamp instead of overflowing int64",
				raw, got, repairName(repair), maxFallbackHours*time.Hour)
		}
	})
}

// TestLoad_password_file_outcome_follows_the_blank_rule pins the one blank rule
// at the app's boundary: a PFX_PASSWORD_FILE value with no rune outside
// White_Space and Default_Ignorable_Code_Point is refused as blank by envx, a
// nonblank one holding NUL or a rune outside the BMP is refused as unencodable,
// and any other value is the configured password, minus at most one trailing
// line ending. Each refusal carries its own sentinel only. The pools are drawn
// explicitly because arbitrary text almost never yields a blank value, and the
// file channel carries NUL, which an environment variable cannot. Serial.
func TestLoad_password_file_outcome_follows_the_blank_rule(t *testing.T) {
	blank := []rune{' ', '\t', '\n', '\r', '\u00a0', '\u3000', '\u2028', '\ufeff', '\u200b', '\u00ad', '\u2060', '\u3164', '\U000E01F0'}
	outsideBlank := []rune{'a', 'Z', '9', '!', '\u00e9', '\u65e5', '\x00', '\ufffd', '\u0600', '\ufff9', '\ufffa', '\ufffb', '\U000110BD', '\U00013430'}
	path := filepath.Join(t.TempDir(), "pfx-password")
	unsetEnv(t, "PFX_PASSWORD")
	t.Setenv("PFX_PASSWORD_FILE", path)
	t.Setenv("PFX_ALLOW_EMPTY_PASSWORD", "")
	check := func(fatalf func(string, ...any), content string) {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			fatalf("setup: write the password file: %v", err)
		}
		hasOutside := strings.ContainsFunc(content, func(r rune) bool { return !slices.Contains(blank, r) })
		cfg, err := Load()
		switch {
		case !hasOutside:
			if !errors.Is(err, errEmptyPassword) || !errors.Is(err, envx.ErrBlankSecret) || errors.Is(err, errUnencodablePassword) {
				fatalf("Load(PFX_PASSWORD_FILE=%q) = %v, want errEmptyPassword carrying envx.ErrBlankSecret alone: no rune is outside the blank class", content, err)
			}
		case strings.ContainsFunc(content, func(r rune) bool { return r == 0 || r > 0xFFFF }):
			if !errors.Is(err, errUnencodablePassword) || errors.Is(err, errEmptyPassword) || errors.Is(err, envx.ErrBlankSecret) {
				fatalf("Load(PFX_PASSWORD_FILE=%q) = %v, want errUnencodablePassword alone: the value is not blank, and PKCS#12 carries neither NUL nor a rune outside the BMP", content, err)
			}
		default:
			want := content
			if w, ok := strings.CutSuffix(want, "\n"); ok {
				want = strings.TrimSuffix(w, "\r")
			}
			if err != nil || cfg.Password.Reveal() != want || cfg.PasswordStatus != passwordConfigured {
				fatalf("Load(PFX_PASSWORD_FILE=%q) = %v, password %q, status %q; want %q kept as configured",
					content, err, cfg.Password.Reveal(), cfg.PasswordStatus, want)
			}
		}
	}
	// Exactly one trailing line ending goes: LF, or CRLF as one.
	for _, content := range []string{"pw\n", "pw\r\n", "pw\n\n", "pw\r\n\r\n", "pw\r"} {
		check(t.Fatalf, content)
	}
	rapid.Check(t, func(t *rapid.T) {
		runes := rapid.SliceOf(rapid.OneOf(
			rapid.SampledFrom(blank),
			rapid.SampledFrom(outsideBlank),
		)).Draw(t, "runes")
		check(t.Fatalf, string(runes))
	})
}

// TestParseMaxScanEntries_permitted_budget_and_padding_invariant pins the
// properties of the MAX_SCAN_ENTRIES parser over arbitrary env values: surrounding
// whitespace can never change the decision, every derived budget is a positive
// count no greater than the ceiling (there is deliberately no value that disables
// it), and the repair classification always agrees with the value derived.
func TestParseMaxScanEntries_permitted_budget_and_padding_invariant(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		// A plain rapid.String() generator almost never produces the values that
		// decide this parser, so the interesting inputs are drawn explicitly
		// alongside arbitrary text.
		v := rapid.OneOf(
			rapid.SampledFrom([]string{"", " ", "0", "00", "+0", "false", "-1", "1", "5000", "10000", "200000", "200001"}),
			rapid.StringMatching(`[ \t]*[-+]?[0-9]{0,7}[ \t]*`),
			rapid.String(),
		).Draw(t, "env_value")
		got, repair := parseMaxScanEntries(v)

		padded, paddedRepair := parseMaxScanEntries(" \t" + v + "\n ")
		if padded != got || paddedRepair != repair {
			t.Errorf("parseMaxScanEntries(%q) = %d/%d but padded variant = %d/%d, want padding-invariant",
				v, got, repair, padded, paddedRepair)
		}

		// No input may yield a non-positive or above-ceiling budget: a zero budget
		// would refuse every tree, and an above-ceiling one would reopen the
		// single-scan exhaustion path the ceiling exists to close.
		if got < 1 || got > scanbudget.Ceiling {
			t.Errorf("parseMaxScanEntries(%q) = %d, want a budget in [1, %d]", v, got, scanbudget.Ceiling)
		}

		switch repair {
		case scanEntriesClamped:
			if got != scanbudget.Ceiling {
				t.Errorf("parseMaxScanEntries(%q) reported a clamp but returned %d, want %d",
					v, got, scanbudget.Ceiling)
			}
		case scanEntriesInvalid:
			if got != scanbudget.Default {
				t.Errorf("parseMaxScanEntries(%q) reported an invalid value but returned %d, want %d",
					v, got, scanbudget.Default)
			}
		case scanEntriesAccepted:
		default:
			t.Errorf("parseMaxScanEntries(%q) reported an unknown repair kind %d", v, repair)
		}
	})
}

// TestParseMaxScanEntries_accepts_every_count_up_to_the_ceiling anchors the derived
// budget to the configured NUMBER across the whole accepted range, which the
// invariant property above cannot: that property accepts ANY count in range, so a
// parse that rounded, floored, or substituted the default would satisfy it
// everywhere except the handful of values the table names.
func TestParseMaxScanEntries_accepts_every_count_up_to_the_ceiling(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.IntRange(1, scanbudget.Ceiling).Draw(t, "entries")
		raw := strconv.Itoa(n)
		got, repair := parseMaxScanEntries(raw)
		if repair != scanEntriesAccepted {
			t.Fatalf("parseMaxScanEntries(%q) repair = %s, want scanEntriesAccepted: every count up to the ceiling is usable as configured",
				raw, scanRepairName(repair))
		}
		if got != n {
			t.Errorf("parseMaxScanEntries(%q) = %d, want %d", raw, got, n)
		}
	})
}

// TestParseMaxScanEntries_clamps_every_value_above_the_ceiling covers the clamp arm
// over the whole above-ceiling range rather than at the values the table names. The
// ceiling is the bound that keeps ONE scan from enumerating an unbounded tree, so
// the arm has to hold for every value a deployment can write, including values past
// int64 that reach it through the overflow path rather than the comparison.
func TestParseMaxScanEntries_clamps_every_value_above_the_ceiling(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		n := rapid.Int64Range(scanbudget.Ceiling+1, math.MaxInt64).Draw(t, "entries")
		raw := strconv.FormatInt(n, 10)
		got, repair := parseMaxScanEntries(raw)
		if repair != scanEntriesClamped || got != scanbudget.Ceiling {
			t.Errorf("parseMaxScanEntries(%q) = %d/%s, want %d/scanEntriesClamped: an above-ceiling budget must clamp instead of being accepted",
				raw, got, scanRepairName(repair), scanbudget.Ceiling)
		}
	})
}
