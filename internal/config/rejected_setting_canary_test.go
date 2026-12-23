package config

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/cplieger/go/slogx/capture"
)

// canary stands for a credential pasted into the wrong variable.
const canary = "pasted-credential-canary"

// numericCanary is a canary the numeric settings clamp rather than reject.
const numericCanary = "987654321987654321987"

// assertNoValueLogged fails when any captured record's message or attribute
// holds want, which rule 10.2 keeps out of every diagnostic.
func assertNoValueLogged(t *testing.T, logs *capture.Recorder, want string) {
	t.Helper()
	for _, r := range logs.Records() {
		if strings.Contains(r.Message, want) {
			t.Errorf("record %q quotes the rejected value %q", r.Message, want)
		}
		r.Attrs(func(a slog.Attr) bool {
			if strings.Contains(a.Value.Resolve().String(), want) {
				t.Errorf("record %q attribute %s=%q quotes the rejected value %q", r.Message, a.Key, a.Value.Resolve().String(), want)
			}
			return true
		})
	}
}

func TestLoad_rejected_setting_warnings_name_the_setting_never_the_value(t *testing.T) {
	for _, tc := range []struct {
		setting, raw, message string
		positions             string
	}{
		{setting: "OUTPUT_LIFECYCLE", raw: canary, message: "unknown OUTPUT_LIFECYCLE"},
		{setting: "OUTPUT_FILE_MODE", raw: canary, message: "unknown OUTPUT_FILE_MODE"},
		{setting: "PFX_ENCODER", raw: canary, message: "unknown PFX_ENCODER"},
		{setting: "FALLBACK_SCAN_HOURS", raw: canary, message: "invalid FALLBACK_SCAN_HOURS"},
		{setting: "FALLBACK_SCAN_HOURS", raw: numericCanary, message: "FALLBACK_SCAN_HOURS too large"},
		{setting: "MAX_SCAN_ENTRIES", raw: canary, message: "invalid MAX_SCAN_ENTRIES"},
		{setting: "MAX_SCAN_ENTRIES", raw: numericCanary, message: "MAX_SCAN_ENTRIES too large"},
		{setting: "OUTPUT_LAYOUT", raw: canary, message: "unknown OUTPUT_LAYOUT"},
		{setting: "OUTPUT_FORMATS", raw: "pem," + canary, message: "OUTPUT_FORMATS contains unrecognized formats", positions: "2"},
		{setting: "INPUT_EXCLUDE_PATHS", raw: "certs/a,/" + canary + ",../" + canary, message: "INPUT_EXCLUDE_PATHS contains entries", positions: "2, 3"},
	} {
		t.Run(tc.setting+"="+tc.raw, func(t *testing.T) {
			t.Setenv("PFX_PASSWORD", "pw")
			t.Setenv(tc.setting, tc.raw)
			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if n := logs.CountLevel(slog.LevelWarn, tc.message); n != 1 {
				t.Fatalf("Load() with %s=%q logged %d WARN records matching %q, want 1 naming the setting (logs %v)",
					tc.setting, tc.raw, n, tc.message, logs.Messages())
			}
			assertNoValueLogged(t, logs, canary)
			assertNoValueLogged(t, logs, numericCanary)
			if tc.positions != "" && !logs.HasAttr(capture.Message(tc.message), "positions", tc.positions) {
				t.Errorf("the WARN for %s=%q carries positions=%q, want %q (logs %v)",
					tc.setting, tc.raw, mustAttr(t, logs, tc.message, "positions"), tc.positions, logs.Messages())
			}
		})
	}
}

func TestWarnInvalidLogLevel_names_the_setting_never_the_value(t *testing.T) {
	t.Setenv("LOG_LEVEL", canary)
	logs := capture.Default(t)

	WarnInvalidLogLevel()

	if n := logs.CountLevel(slog.LevelWarn, "invalid LOG_LEVEL"); n != 1 {
		t.Fatalf("WarnInvalidLogLevel() logged %d WARN records naming LOG_LEVEL, want 1 (logs %v)", n, logs.Messages())
	}
	assertNoValueLogged(t, logs, canary)
}
