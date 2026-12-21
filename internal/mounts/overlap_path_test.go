package mounts

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestResolvePhysicalPath_names_only_the_callers_path pins the path rule on the
// overlap check's errors: a link whose target is gone fails on a path inside the
// target, and the error names only the path the caller passed, the cause kept.
func TestResolvePhysicalPath_names_only_the_callers_path(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "input")
	target := filepath.Join(dir, "rotated-away", "certs")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, err := resolvePhysicalPath(link, nil)
	if err == nil {
		t.Fatal("resolvePhysicalPath(dangling link) = nil error, want one")
	}
	if strings.Contains(err.Error(), "rotated-away") || !strings.Contains(err.Error(), link) {
		t.Errorf("error %q, want it to name %q and nothing inside the link's target", err, link)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("error %q no longer matches fs.ErrNotExist", err)
	}
}
