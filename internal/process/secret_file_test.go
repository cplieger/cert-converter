package process_test

import (
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/testcerts"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/slogx/capture"
)

// newSecretAwareScanner builds a bundle-enabled scanner that treats the given
// root-relative paths as secret files to skip.
func newSecretAwareScanner(certsRoot, outRoot string, secrets ...string) *process.Scanner {
	return process.New(&process.Options{
		CertsRoot:          certsRoot,
		OutRoot:            outRoot,
		Password:           masked.NewSecret("pw"),
		InputPassword:      masked.NewSecret("pw"),
		InputPasswordReady: true,
		Encoder:            convert.EncNameModern2023,
		SecretFiles:        layout.NewSecretFiles(secrets),
	})
}

// TestScannerRun_skips_a_configured_secret_file covers a password file that
// sits under /input with a source name: the scan must neither decode nor name
// it, while a real pair whose name merely contains the secret's basename still
// converts. Serial: it captures the process-global slog default.
func TestScannerRun_skips_a_configured_secret_file(t *testing.T) {
	certsRoot := t.TempDir()
	outRoot := t.TempDir()

	// A password file named like a bundle source, which a non-skipping scan
	// would open and fail to decode, naming it.
	const secretRel = "service.pfx"
	if err := os.WriteFile(filepath.Join(certsRoot, secretRel), []byte("a-real-password\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A convertible pair whose name contains the secret's whole name, to prove
	// the skip is an exact-path match and not a substring one.
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "service.example.com", "ecdsa")
	if err := os.WriteFile(filepath.Join(certsRoot, "old-service.pfx.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certsRoot, "old-service.pfx.key"), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	logs := capture.Default(t)
	scanner := newSecretAwareScanner(certsRoot, outRoot, secretRel)

	res, err := scanner.Run(t.Context())
	if err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}

	if res.Converted != 1 {
		t.Errorf("Converted = %d, want 1: the look-alike pair converts and the secret file does not", res.Converted)
	}
	if res.Failed != 0 {
		t.Errorf("Failed = %d, want 0: the secret file must not be read as a bundle", res.Failed)
	}
	if _, err := os.Stat(filepath.Join(outRoot, secretRel)); !os.IsNotExist(err) {
		t.Errorf("os.Stat(output/%s) err = %v, want not-exist: the secret file produced an artifact", secretRel, err)
	}
	if _, err := os.Stat(filepath.Join(outRoot, "old-service.pfx.pfx")); err != nil {
		t.Errorf("the look-alike pair produced no artifact: %v", err)
	}
	// The look-alike's own records contain secretRel as a substring, so a
	// record names the secret only where secretRel stands as a whole word.
	namesSecret := func(text string) bool {
		return slices.Contains(strings.FieldsFunc(text, func(r rune) bool {
			return r == ' ' || r == ':' || r == ',' || r == '"' || r == '/'
		}), secretRel)
	}
	for _, r := range logs.Records() {
		if namesSecret(r.Message) {
			t.Errorf("record message %q names the secret file", r.Message)
		}
		r.Attrs(func(a slog.Attr) bool {
			if v := a.Value.String(); namesSecret(v) {
				t.Errorf("record %q attr %s = %q names the secret file", r.Message, a.Key, v)
			}
			return true
		})
	}
	if logs.CountExact(layout.SecretSkipMsg) == 0 {
		t.Errorf("no %q record; the secret file was not recognised as one", layout.SecretSkipMsg)
	}
}

// TestScannerRun_leaves_an_unrelated_decode_error_intact pins that the skip
// does not rewrite ordinary diagnostics: a genuine bundle that fails to decode
// still reports its own "decode input bundle" cause, unchanged, under its own
// path. Serial: it captures the process-global slog default.
func TestScannerRun_leaves_an_unrelated_decode_error_intact(t *testing.T) {
	certsRoot := t.TempDir()
	outRoot := t.TempDir()
	if err := os.WriteFile(filepath.Join(certsRoot, "broken.pfx"), []byte("not a pkcs12 bundle"), 0o600); err != nil {
		t.Fatal(err)
	}

	logs := capture.Default(t)
	// "pfx" and "broken" as bare secret names are the shape a text rewrite by
	// name would mistake for a path inside the decode error.
	scanner := newSecretAwareScanner(certsRoot, outRoot, "pfx", "broken")

	if _, err := scanner.Run(t.Context()); err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}

	if !logs.HasAttr(capture.Message("conversion failed"), "path", "broken.pfx") {
		t.Errorf("a real bundle's decode failure was not reported with its own path; logs %v", logs.Messages())
	}
	var found bool
	for _, r := range logs.Records() {
		r.Attrs(func(a slog.Attr) bool {
			if a.Key == "error" && strings.HasPrefix(a.Value.String(), "decode input bundle: ") {
				found = true
			}
			return true
		})
	}
	if !found {
		t.Errorf("no error attr starting %q; logs %v", "decode input bundle: ", logs.Messages())
	}
}

// TestScannerRun_never_reads_a_secret_file_named_as_a_key covers a password
// file whose name makes it a certificate's sibling key: the pair must not be
// read through it, so the certificate stands as one without a key, and no
// record names the file. Serial: it captures the process-global slog default.
func TestScannerRun_never_reads_a_secret_file_named_as_a_key(t *testing.T) {
	certsRoot := t.TempDir()
	outRoot := t.TempDir()
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "site.example.com", "ecdsa")
	if err := os.WriteFile(filepath.Join(certsRoot, "site.crt"), certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	// A usable key, so a scan that reads it converts the pair: the conversion
	// count is the witness that the file was opened.
	const secretRel = "site.key"
	if err := os.WriteFile(filepath.Join(certsRoot, secretRel), keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	logs := capture.Default(t)
	res, err := newSecretAwareScanner(certsRoot, outRoot, secretRel).Run(t.Context())
	if err != nil {
		t.Fatalf("Run = %v, want nil", err)
	}

	if res.Converted != 0 {
		t.Errorf("Converted = %d, want 0: the pair was read through the secret file", res.Converted)
	}
	if res.Orphan != 1 {
		t.Errorf("Orphan = %d, want 1: with its key skipped the certificate has none", res.Orphan)
	}
	for _, r := range logs.Records() {
		r.Attrs(func(a slog.Attr) bool {
			if v := a.Value.String(); strings.Contains(v, secretRel) {
				t.Errorf("record %q attr %s = %q names the secret file", r.Message, a.Key, v)
			}
			return true
		})
	}
}
