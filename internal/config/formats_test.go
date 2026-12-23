package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/go/envx/v3"
	"github.com/cplieger/go/slogx/capture"
)

func TestLoad_wiresOutputFormatsAndLayout(t *testing.T) {
	for _, tc := range []struct {
		name               string
		formats            string
		layout             string
		lifecycle          string
		wantFormats        outputpolicy.Formats
		wantExplicit       bool
		wantLayout         outputpolicy.Layout
		wantLayoutExplicit bool
		wantLifecycle      outputpolicy.Lifecycle
		wantWarning        string
	}{
		{
			name: "unset defaults to pfx flat warn", wantFormats: outputpolicy.Formats{PFX: true},
			wantLayout: outputpolicy.LayoutFlat, wantLifecycle: outputpolicy.LifecycleWarn,
		},
		{
			name: "full matrix in mirror layout", formats: "pfx,pem", layout: "mirror", lifecycle: "sync",
			wantFormats: outputpolicy.Formats{PFX: true, PEM: true}, wantExplicit: true, wantLayout: outputpolicy.LayoutMirror,
			wantLayoutExplicit: true, wantLifecycle: outputpolicy.LifecycleSync,
		},
		{
			name: "pem only in flat layout", formats: "pem", layout: "flat", lifecycle: "warn",
			wantFormats: outputpolicy.Formats{PEM: true}, wantExplicit: true, wantLayout: outputpolicy.LayoutFlat,
			wantLayoutExplicit: true, wantLifecycle: outputpolicy.LifecycleWarn,
		},
		{
			name: "flat sync stays sync", layout: "flat", lifecycle: "sync",
			wantFormats: outputpolicy.Formats{PFX: true}, wantLayout: outputpolicy.LayoutFlat,
			wantLayoutExplicit: true, wantLifecycle: outputpolicy.LifecycleSync,
		},
		{
			name: "unknown formats are ignored", formats: "jks,pem", wantFormats: outputpolicy.Formats{PEM: true},
			wantLayout: outputpolicy.LayoutFlat, wantLifecycle: outputpolicy.LifecycleWarn,
			wantWarning: "OUTPUT_FORMATS contains unrecognized formats",
		},
		{
			name: "unknown layout falls back to the default", layout: "tree", wantFormats: outputpolicy.Formats{PFX: true},
			wantLayout: outputpolicy.LayoutFlat, wantLifecycle: outputpolicy.LifecycleWarn,
			wantWarning: "unknown OUTPUT_LAYOUT",
		},
		{
			name: "unknown formats disable sync cleanup", formats: "pfx,pme", lifecycle: "sync",
			wantFormats: outputpolicy.Formats{PFX: true}, wantLayout: outputpolicy.LayoutFlat,
			wantLifecycle: outputpolicy.LifecycleWarn,
			wantWarning:   "OUTPUT_LIFECYCLE=sync is disabled because OUTPUT_FORMATS is invalid",
		},
		{
			name: "unknown layout disables sync cleanup", formats: "pfx", layout: "flta", lifecycle: "sync",
			wantFormats: outputpolicy.Formats{PFX: true}, wantExplicit: true, wantLayout: outputpolicy.LayoutFlat,
			wantLifecycle: outputpolicy.LifecycleWarn,
			wantWarning:   "unknown OUTPUT_LAYOUT",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			t.Setenv("OUTPUT_FORMATS", tc.formats)
			t.Setenv("OUTPUT_LAYOUT", tc.layout)
			t.Setenv("OUTPUT_LIFECYCLE", tc.lifecycle)
			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.Formats != tc.wantFormats {
				t.Errorf("Load() Formats = %+v, want %+v", cfg.Formats, tc.wantFormats)
			}
			if cfg.FormatsExplicit != tc.wantExplicit {
				t.Errorf("Load() FormatsExplicit = %v, want %v", cfg.FormatsExplicit, tc.wantExplicit)
			}
			if cfg.Layout != tc.wantLayout {
				t.Errorf("Load() Layout = %q, want %q", cfg.Layout, tc.wantLayout)
			}
			if cfg.LayoutExplicit != tc.wantLayoutExplicit {
				t.Errorf("Load() LayoutExplicit = %v, want %v", cfg.LayoutExplicit, tc.wantLayoutExplicit)
			}
			if cfg.Lifecycle != tc.wantLifecycle {
				t.Errorf("Load() Lifecycle = %q, want %q", cfg.Lifecycle, tc.wantLifecycle)
			}
			if tc.wantWarning == "" {
				return
			}
			if count := logs.CountLevel(slog.LevelWarn, tc.wantWarning); count != 1 {
				t.Errorf("Load() logged %q %d times, want 1 (logs %v)", tc.wantWarning, count, logs.Messages())
			}
		})
	}
}

func TestLoad_wiresInputExcludePaths(t *testing.T) {
	for _, tc := range []struct {
		name          string
		raw           string
		wantPaths     []string
		wantExclude   []string
		wantKeep      []string
		wantWarning   string
		wantPositions string
	}{
		{name: "unset excludes nothing", wantKeep: []string{"clients/identity.crt"}},
		{
			name: "a directory covers what is beneath it", raw: "clients",
			wantPaths:   []string{"clients"},
			wantExclude: []string{"clients", "clients/identity.crt", "clients/eu/a.pfx"},
			wantKeep:    []string{"server/site.crt", "clientsx/site.crt"},
		},
		{
			name: "entries are trimmed, cleaned, deduplicated and sorted", raw: " z/ , ./a , a ,, m/n ",
			wantPaths:   []string{"a", "m/n", "z"},
			wantExclude: []string{"a/x.crt", "m/n/x.crt", "z/x.crt"},
			wantKeep:    []string{"b/x.crt"},
		},
		{
			name: "an absolute entry is refused", raw: "/etc/ssl,clients",
			wantPaths:   []string{"clients"},
			wantExclude: []string{"clients/identity.crt"},
			wantKeep:    []string{"etc/ssl/site.crt"},
			wantWarning: "INPUT_EXCLUDE_PATHS contains entries that are not usable relative paths",
		},
		{
			name: "a traversing entry is refused", raw: "../outside,clients/eu",
			wantPaths:   []string{"clients/eu"},
			wantExclude: []string{"clients/eu/identity.crt"},
			wantKeep:    []string{"clients/us/identity.crt"},
			wantWarning: "INPUT_EXCLUDE_PATHS contains entries that are not usable relative paths",
		},
		{
			name: "a written traversal is refused even when it cleans back inside", raw: "clients/eu,clients/../server",
			wantPaths:     []string{"clients/eu"},
			wantExclude:   []string{"clients/eu/identity.crt"},
			wantKeep:      []string{"server/site.crt"},
			wantWarning:   "INPUT_EXCLUDE_PATHS contains entries that are not usable relative paths",
			wantPositions: "2",
		},
		{
			name: "a self-referential entry is refused rather than excluding the whole tree", raw: ".",
			wantKeep:    []string{"server/site.crt"},
			wantWarning: "INPUT_EXCLUDE_PATHS contains entries that are not usable relative paths",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			t.Setenv("INPUT_EXCLUDE_PATHS", tc.raw)
			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if got := cfg.Exclude.Paths(); !slices.Equal(got, tc.wantPaths) {
				t.Errorf("Load() Exclude.Paths() = %v, want %v", got, tc.wantPaths)
			}
			for _, rel := range tc.wantExclude {
				if !cfg.Exclude.Excludes(rel) {
					t.Errorf("Load(INPUT_EXCLUDE_PATHS=%q) Exclude.Excludes(%q) = false, want true", tc.raw, rel)
				}
			}
			for _, rel := range tc.wantKeep {
				if cfg.Exclude.Excludes(rel) {
					t.Errorf("Load(INPUT_EXCLUDE_PATHS=%q) Exclude.Excludes(%q) = true, want false", tc.raw, rel)
				}
			}
			if tc.wantWarning == "" {
				return
			}
			if count := logs.CountLevel(slog.LevelWarn, tc.wantWarning); count != 1 {
				t.Errorf("Load() logged %q %d times, want 1 (logs %v)", tc.wantWarning, count, logs.Messages())
			}
			if tc.wantPositions != "" && !logs.HasAttr(capture.Message(tc.wantWarning), "positions", tc.wantPositions) {
				t.Errorf("Load(INPUT_EXCLUDE_PATHS=%q) did not name the refused entry as positions=%q (logs %v)",
					tc.raw, tc.wantPositions, logs.Messages())
			}
		})
	}
}

// TestLoad_unusableExcludeEntryDisarmsSync pins the safety valve on the mode
// contract: an INPUT_EXCLUDE_PATHS value this app could only partly parse must
// not authorize a deletion, exactly as an invalid OUTPUT_FORMATS or
// OUTPUT_LAYOUT does not.
func TestLoad_unusableExcludeEntryDisarmsSync(t *testing.T) {
	for _, tc := range []struct {
		name          string
		raw           string
		wantLifecycle outputpolicy.Lifecycle
		wantWarning   bool
	}{
		{name: "every entry usable keeps sync", raw: "clients", wantLifecycle: outputpolicy.LifecycleSync},
		{name: "an absolute entry disarms sync", raw: "/etc/ssl,clients", wantLifecycle: outputpolicy.LifecycleWarn, wantWarning: true},
		{name: "a traversing entry disarms sync", raw: "../outside", wantLifecycle: outputpolicy.LifecycleWarn, wantWarning: true},
		{name: "a written traversal disarms sync", raw: "clients,clients/../server", wantLifecycle: outputpolicy.LifecycleWarn, wantWarning: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			t.Setenv("OUTPUT_LIFECYCLE", "sync")
			t.Setenv("INPUT_EXCLUDE_PATHS", tc.raw)
			logs := capture.Default(t)

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.Lifecycle != tc.wantLifecycle {
				t.Errorf("Load(INPUT_EXCLUDE_PATHS=%q, OUTPUT_LIFECYCLE=sync) Lifecycle = %q, want %q",
					tc.raw, cfg.Lifecycle, tc.wantLifecycle)
			}
			const disarmed = "OUTPUT_LIFECYCLE=sync is disabled because INPUT_EXCLUDE_PATHS is partly unusable"
			if got := logs.CountLevel(slog.LevelWarn, disarmed) > 0; got != tc.wantWarning {
				t.Errorf("Load(INPUT_EXCLUDE_PATHS=%q) reported the sync downgrade = %v, want %v: %v",
					tc.raw, got, tc.wantWarning, logs.Messages())
			}
		})
	}
}

func TestLoad_wiresInputBundlePassword(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env       string
		fileBytes []byte
		want      string
		wantReady bool
	}{
		{name: "unset leaves bundle input disabled"},
		{name: "environment value is verbatim", env: " input secret ", want: " input secret ", wantReady: true},
		// Default_Ignorable_Code_Point leaves out U+0600 and U+FFF9 to U+FFFB, so
		// each of these is a password.
		{name: "U+0600 alone is kept", env: "\u0600", want: "\u0600", wantReady: true},
		{name: "U+0600 alone in the file is kept", fileBytes: []byte("\u0600"), want: "\u0600", wantReady: true},
		{name: "U+0600 beside a Hangul filler is kept", env: "\u0600\u3164", want: "\u0600\u3164", wantReady: true},
		{name: "U+FFF9 alone is kept", env: "\ufff9", want: "\ufff9", wantReady: true},
		{name: "U+FFFA alone is kept", env: "\ufffa", want: "\ufffa", wantReady: true},
		{name: "U+FFFB alone is kept", env: "\ufffb", want: "\ufffb", wantReady: true},
		{name: "U+FFF9 alone in the file is kept", fileBytes: []byte("\ufff9"), want: "\ufff9", wantReady: true},
		{name: "U+FFFA alone in the file is kept", fileBytes: []byte("\ufffa"), want: "\ufffa", wantReady: true},
		{name: "U+FFFB alone in the file is kept", fileBytes: []byte("\ufffb"), want: "\ufffb", wantReady: true},
		{name: "file wins and loses one trailing newline", env: "ignored", fileBytes: []byte("from-file\n"), want: "from-file", wantReady: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			if tc.env != "" {
				t.Setenv("INPUT_PFX_PASSWORD", tc.env)
			}
			if tc.fileBytes != nil {
				file := filepath.Join(t.TempDir(), "input-pfx-password")
				if err := os.WriteFile(file, tc.fileBytes, 0o600); err != nil {
					t.Fatalf("setup: write input password file: %v", err)
				}
				t.Setenv("INPUT_PFX_PASSWORD_FILE", file)
			}

			cfg, err := Load()
			if err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}
			if cfg.InputPassword.Reveal() != tc.want {
				t.Errorf("Load() InputPassword = %q, want %q", cfg.InputPassword.Reveal(), tc.want)
			}
			if cfg.InputPasswordReady != tc.wantReady {
				t.Errorf("Load() InputPasswordReady = %v, want %v", cfg.InputPasswordReady, tc.wantReady)
			}
		})
	}
}

// TestLoad_refusesUnusableInputBundlePassword pins that an input password
// that is set but unusable stops the start, an empty one included, with or
// without the output opt-out, which never applies to input. With the opt-out
// set, PFX_PASSWORD is unset, so the output runs on the empty password and only
// the input password can be refused.
func TestLoad_refusesUnusableInputBundlePassword(t *testing.T) {
	for _, tc := range []struct {
		name      string
		env       string
		file      string
		cause     error
		envxBlank bool // envx itself refused the value as blank
	}{
		{name: "missing secret file", env: absent, file: filepath.Join(t.TempDir(), "absent"), cause: envx.ErrSecretFileUnreadable},
		{name: "empty environment password", env: "", cause: errEmptyInputPassword, envxBlank: true},
		{name: "blank environment password", env: " \t", cause: errEmptyInputPassword, envxBlank: true},
		{name: "supplementary default-ignorable environment password", env: "\U000E01F0", cause: errEmptyInputPassword, envxBlank: true},
		{name: "unencodable environment password", env: "supplementary \U0001F600", cause: errUnencodablePassword},
		{name: "U+110BD environment password", env: "\U000110BD", cause: errUnencodablePassword},
		{name: "U+13430 environment password", env: "\U00013430", cause: errUnencodablePassword},
	} {
		for _, optout := range []string{absent, "true"} {
			t.Run(tc.name+", PFX_ALLOW_EMPTY_PASSWORD "+optout, func(t *testing.T) {
				isolateFormatConfig(t)
				setUnlessAbsent(t, "INPUT_PFX_PASSWORD", tc.env)
				setUnlessAbsent(t, "PFX_ALLOW_EMPTY_PASSWORD", optout)
				if optout != absent {
					unsetEnv(t, "PFX_PASSWORD")
				}
				if tc.file != "" {
					t.Setenv("INPUT_PFX_PASSWORD_FILE", tc.file)
				}
				_, err := Load()
				if !errors.Is(err, tc.cause) {
					t.Errorf("Load() error = %v, want errors.Is(..., %v)", err, tc.cause)
				}
				if errors.Is(err, errEmptyInputPassword) && errors.Is(err, errUnencodablePassword) {
					t.Errorf("Load() error = %v carries both the blank and the encoding refusal, want one", err)
				}
				if got := errors.Is(err, envx.ErrBlankSecret); got != tc.envxBlank {
					t.Errorf("Load() error = %v carries envx.ErrBlankSecret = %v, want %v", err, got, tc.envxBlank)
				}
			})
		}
	}
}

// isolateFormatConfig gives the required OUTPUT PFX channel one stable value
// and pins the settings Load reads beside it. TestMain has already cleared every
// password setting the host exports.
func isolateFormatConfig(t *testing.T) {
	t.Helper()
	t.Setenv("PFX_PASSWORD", "output-password")
	t.Setenv("PFX_ENCODER", "modern2023")
	t.Setenv("FALLBACK_SCAN_HOURS", "6")
	t.Setenv("MAX_SCAN_ENTRIES", "10000")
	unsetEnv(t, "INPUT_EXCLUDE_PATHS")
}

func unsetEnv(t *testing.T, name string) {
	t.Helper()
	prior, existed := os.LookupEnv(name)
	if err := os.Unsetenv(name); err != nil {
		t.Fatalf("setup: unset %s: %v", name, err)
	}
	t.Cleanup(func() {
		if existed {
			_ = os.Setenv(name, prior)
			return
		}
		_ = os.Unsetenv(name)
	})
}

func TestLoad_refusesBlankInputPasswordFile(t *testing.T) {
	isolateFormatConfig(t)
	file := filepath.Join(t.TempDir(), "input-password")
	if err := os.WriteFile(file, []byte("\n"), 0o600); err != nil {
		t.Fatalf("setup: write blank input password file: %v", err)
	}
	t.Setenv("INPUT_PFX_PASSWORD_FILE", file)

	_, err := Load()
	if !errors.Is(err, errEmptyInputPassword) {
		t.Errorf("Load(blank INPUT_PFX_PASSWORD_FILE) = %v, want errEmptyInputPassword", err)
	}
}

// The input refusal's summary and remedies as an operator must read them,
// written apart from the constants so an edited message fails the test that
// checks it.
const (
	wantInputSummary    = "the configured input PFX password is empty or blank"
	wantInputEnvRemedy  = "Set INPUT_PFX_PASSWORD to a password, or unset it to turn PFX input off"
	wantInputFileRemedy = "Write a password into the file INPUT_PFX_PASSWORD_FILE names, or unset INPUT_PFX_PASSWORD_FILE and set INPUT_PFX_PASSWORD"
)

// TestLoad_empty_input_password_remedy_names_the_channel_that_supplied_it pins
// the whole remedy for each channel, and that a blank input file is never
// answered with "Set INPUT_PFX_PASSWORD": the file wins, so that advice changes
// nothing.
func TestLoad_empty_input_password_remedy_names_the_channel_that_supplied_it(t *testing.T) {
	for _, tc := range []struct {
		name, env, file, content, remedy string
	}{
		{"empty env", "", "", "", wantInputEnvRemedy},
		{"blank env", " \t", "", "", wantInputEnvRemedy},
		{"blank file", absent, "input-password", "\n", wantInputFileRemedy},
		{"BOM file", absent, "input-password", "\ufeff", wantInputFileRemedy},
		{"Hangul filler file", absent, "input-password", "\u3164", wantInputFileRemedy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			setUnlessAbsent(t, "INPUT_PFX_PASSWORD", tc.env)
			if tc.file != "" {
				path := filepath.Join(t.TempDir(), tc.file)
				if err := os.WriteFile(path, []byte(tc.content), 0o600); err != nil {
					t.Fatal(err)
				}
				t.Setenv("INPUT_PFX_PASSWORD_FILE", path)
			} else {
				unsetEnv(t, "INPUT_PFX_PASSWORD_FILE")
			}

			_, err := Load()
			if !errors.Is(err, errEmptyInputPassword) {
				t.Fatalf("Load(%s) = %v, want errEmptyInputPassword", tc.name, err)
			}
			if !strings.HasPrefix(err.Error(), wantInputSummary+": ") {
				t.Errorf("Load(%s) error = %q, want it to start with %q", tc.name, err, wantInputSummary+": ")
			}
			if !strings.HasSuffix(err.Error(), ". "+tc.remedy) {
				t.Errorf("Load(%s) error = %q, want it to end with %q", tc.name, err, tc.remedy)
			}
		})
	}
}

// TestLoad_blankInputPasswordFileErrorKeepsTheFileCause pins that the refusal of
// a blank mounted secret carries envx's ErrBlankSecret and names
// INPUT_PFX_PASSWORD_FILE, the variable the operator has to fix, never the path.
func TestLoad_blankInputPasswordFileErrorKeepsTheFileCause(t *testing.T) {
	isolateFormatConfig(t)
	file := filepath.Join(t.TempDir(), "distinct-blank-input-secret")
	if err := os.WriteFile(file, []byte(" \n"), 0o600); err != nil {
		t.Fatalf("setup: write blank input password file: %v", err)
	}
	t.Setenv("INPUT_PFX_PASSWORD_FILE", file)

	_, err := Load()
	if !errors.Is(err, errEmptyInputPassword) || !errors.Is(err, envx.ErrBlankSecret) {
		t.Fatalf("Load(blank INPUT_PFX_PASSWORD_FILE) = %v, want errEmptyInputPassword carrying envx.ErrBlankSecret", err)
	}
	if !strings.Contains(err.Error(), "from INPUT_PFX_PASSWORD_FILE") {
		t.Errorf("Load(blank INPUT_PFX_PASSWORD_FILE) error = %q, want it to name INPUT_PFX_PASSWORD_FILE", err)
	}
	if strings.Contains(err.Error(), file) || strings.Contains(err.Error(), filepath.Base(file)) {
		t.Errorf("Load(blank INPUT_PFX_PASSWORD_FILE) error = %q, names the secret file path %q or its name", err, file)
	}
}

// TestLoad_reportsWhichChannelSuppliedTheInputPassword pins the two operator
// records of the input-password channel pair: the delivery INFO names the file
// variable only when a file supplied the secret, and envx's ignored-variable WARN
// fires only when both channels are set, the plain one even to the empty string.
// Serial: it swaps slog.Default().
func TestLoad_reportsWhichChannelSuppliedTheInputPassword(t *testing.T) {
	const (
		delivered = "input bundle password configured"
		// Distinct sentinels, so a leak of any one of them is caught on its own.
		fileSecret = "sentinel-input-file-secret"
		envSecret  = "sentinel-input-env-secret"
		basename   = "sentinel-input-basename"
	)
	file := filepath.Join(t.TempDir(), basename)
	if err := os.WriteFile(file, []byte(fileSecret), 0o600); err != nil {
		t.Fatalf("setup: write input password file: %v", err)
	}
	for _, tc := range []struct {
		name          string
		env           string // absent leaves INPUT_PFX_PASSWORD unset
		file          string
		wantDelivered bool
		wantConflict  bool
	}{
		{name: "environment only", env: envSecret},
		{name: "file only", env: absent, file: file, wantDelivered: true},
		// Present but empty is still set, so envx says it is ignored for the
		// file.
		{name: "file beside an empty environment value", env: "", file: file, wantDelivered: true, wantConflict: true},
		{name: "both channels", env: envSecret, file: file, wantDelivered: true, wantConflict: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			isolateFormatConfig(t)
			setUnlessAbsent(t, "INPUT_PFX_PASSWORD", tc.env)
			if tc.file != "" {
				t.Setenv("INPUT_PFX_PASSWORD_FILE", tc.file)
			}
			logs := capture.Default(t)

			if _, err := Load(); err != nil {
				t.Fatalf("Load() = %v, want nil", err)
			}

			gotDelivered := logs.HasAttr(delivered, "source", "INPUT_PFX_PASSWORD_FILE")
			if gotDelivered != tc.wantDelivered {
				t.Errorf("Load(env=%q, file set=%v) logged %q with source=INPUT_PFX_PASSWORD_FILE = %v, want %v (logs %v)",
					tc.env, tc.file != "", delivered, gotDelivered, tc.wantDelivered, logs.Messages())
			}
			wantRecords := 0
			if tc.wantDelivered {
				wantRecords = 1
			}
			if all, info := logs.Count(delivered), logs.CountLevel(slog.LevelInfo, delivered); all != wantRecords || info != wantRecords {
				t.Errorf("Load(env=%q, file set=%v) logged %d %q records, %d at INFO, want exactly %d at INFO (logs %v)",
					tc.env, tc.file != "", all, delivered, info, wantRecords, logs.Messages())
			}
			want := 0
			if tc.wantConflict {
				want = 1
			}
			if got, all := keyIgnoredWarns(logs, "INPUT_PFX_PASSWORD"), logs.Count(keyIgnoredWarn); got != want || all != want {
				t.Errorf("Load(env=%q, file set=%v) logged %d %s WARNs naming INPUT_PFX_PASSWORD and INPUT_PFX_PASSWORD_FILE (%d records in all), want exactly %d (logs %v)",
					tc.env, tc.file != "", got, keyIgnoredWarn, all, want, logs.Messages())
			}
			// Every message, attr key and attr value, so a secret added under any
			// record or attribute is caught, not only the ones asserted above.
			for _, r := range logs.Records() {
				for _, needle := range []string{fileSecret, envSecret, basename} {
					if strings.Contains(r.Message, needle) {
						t.Errorf("Load() logged %q in message %q", needle, r.Message)
					}
					r.Attrs(func(a slog.Attr) bool {
						if strings.Contains(a.Key, needle) || strings.Contains(a.Value.String(), needle) {
							t.Errorf("Load() logged %q in attr %s=%v on %q", needle, a.Key, a.Value, r.Message)
						}
						return true
					})
				}
			}
		})
	}
}

// A blank INPUT_PFX_PASSWORD_FILE is refused like a blank PFX_PASSWORD_FILE,
// never read as "no input password configured", whatever INPUT_PFX_PASSWORD
// and PFX_ALLOW_EMPTY_PASSWORD hold.
func TestLoad_refusesBlankInputPasswordFilePath(t *testing.T) {
	for _, path := range []string{"", " \t "} {
		for _, cell := range blankPathCells {
			t.Run(fmt.Sprintf("path %q, PFX_ALLOW_EMPTY_PASSWORD %q, INPUT_PFX_PASSWORD %q", path, cell.optout, cell.env), func(t *testing.T) {
				isolateFormatConfig(t)
				t.Setenv("INPUT_PFX_PASSWORD_FILE", path)
				setUnlessAbsent(t, "INPUT_PFX_PASSWORD", cell.env)
				setUnlessAbsent(t, "PFX_ALLOW_EMPTY_PASSWORD", cell.optout)
				logs := capture.Default(t)

				_, err := Load()
				if !errors.Is(err, envx.ErrBlankSecretFilePath) || !strings.Contains(err.Error(), "secret INPUT_PFX_PASSWORD from INPUT_PFX_PASSWORD_FILE") {
					t.Errorf("Load() = %v, want envx.ErrBlankSecretFilePath naming INPUT_PFX_PASSWORD and INPUT_PFX_PASSWORD_FILE", err)
				}
				rejectBlankPointerFallbackWarn(t, logs, "INPUT_PFX_PASSWORD_FILE")
			})
		}
	}
}

// TestLoad_refusedInputPasswordFileNeverFallsBack pins that an input secret file
// that stops startup is refused, never replaced by the working INPUT_PFX_PASSWORD
// beside it.
func TestLoad_refusedInputPasswordFileNeverFallsBack(t *testing.T) {
	for _, tc := range []struct {
		name, content string
		cause         error
	}{
		{"blank file", "\n", errEmptyInputPassword},
		{"BOM file", "\ufeff", errEmptyInputPassword},
		{"Hangul filler file", "\u3164", errEmptyInputPassword},
		{"supplementary default-ignorable file", "\U000E01F0", errEmptyInputPassword},
		{"unencodable file", "pw-\U0001F600", errUnencodablePassword},
		{"U+110BD file", "\U000110BD", errUnencodablePassword},
		{"U+13430 file", "\U00013430", errUnencodablePassword},
	} {
		// The output opt-out never applies to input, so each file is refused
		// with it set too, and then with PFX_PASSWORD unset, so the output
		// runs on the empty password.
		for _, optout := range []string{absent, "true"} {
			t.Run(tc.name+", PFX_ALLOW_EMPTY_PASSWORD "+optout, func(t *testing.T) {
				isolateFormatConfig(t)
				file := filepath.Join(t.TempDir(), "input-password")
				if err := os.WriteFile(file, []byte(tc.content), 0o600); err != nil {
					t.Fatalf("setup: write input password file: %v", err)
				}
				t.Setenv("INPUT_PFX_PASSWORD", "a-real-password")
				t.Setenv("INPUT_PFX_PASSWORD_FILE", file)
				setUnlessAbsent(t, "PFX_ALLOW_EMPTY_PASSWORD", optout)
				if optout != absent {
					unsetEnv(t, "PFX_PASSWORD")
				}

				_, err := Load()
				if !errors.Is(err, tc.cause) {
					t.Fatalf("Load(%s, INPUT_PFX_PASSWORD set) = %v, want errors.Is(..., %v)", tc.name, err, tc.cause)
				}
				blank := tc.cause == errEmptyInputPassword
				if errors.Is(err, envx.ErrBlankSecret) != blank || (blank && errors.Is(err, errUnencodablePassword)) || (!blank && errors.Is(err, errEmptyInputPassword)) {
					t.Errorf("Load(%s) = %v, want the %v refusal alone, carrying envx.ErrBlankSecret only for a blank file", tc.name, err, tc.cause)
				}
			})
		}
	}
}
