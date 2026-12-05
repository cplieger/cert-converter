package main

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cplieger/cert-converter/internal/layout"
)

// TestSecretFilesUnder_lists_the_root_relative_forms pins the paths the walks
// skip: the secret file's path relative to the input root, derived through a
// symlinked root as the scanner reaches it, and nothing for a file outside the
// root, which the walks never reach.
func TestSecretFilesUnder_lists_the_root_relative_forms(t *testing.T) {
	t.Parallel()
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "input")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(target, "credentials"), 0o750); err != nil {
		t.Fatal(err)
	}
	inside := filepath.Join(link, "credentials", "pfx-pass")
	if err := os.WriteFile(inside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "secret")

	got := secretFilesUnder([]string{inside, outside}, link)

	if want := filepath.Join("credentials", "pfx-pass"); !slices.Contains(got, want) {
		t.Errorf("secretFilesUnder = %q, missing %q", got, want)
	}
	for _, f := range got {
		if filepath.IsAbs(f) || !filepath.IsLocal(f) {
			t.Errorf("secretFilesUnder = %q: %q is not a root-relative path", got, f)
		}
	}
}

func TestExcludedPathsAttr_leaves_out_a_secret_file(t *testing.T) {
	t.Parallel()
	secrets := layout.NewSecretFiles([]string{"credentials/pfx-pass"})
	got := excludedPathsAttr([]string{"credentials/pfx-pass", "credentials/pfx-pass.bak", "vendor\nb"}, secrets)
	if want := "credentials/pfx-pass.bak,vendor b"; got != want {
		t.Errorf("excludedPathsAttr = %q, want %q", got, want)
	}
}
