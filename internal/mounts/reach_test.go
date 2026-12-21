package mounts

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

const (
	wantLinkMsg    = "required volume is a symbolic link; refusing to start"
	wantChangedMsg = "required volume changed while it was checked; refusing to start"
)

// TestVerify_refuses_a_link_at_the_output_path pins the no-follow check of
// /output: a link there is refused even when it names a usable directory, with
// no reach read and no probe run, while /input still follows one.
// Serial (no t.Parallel): it swaps the probe seam and slog.Default().
func TestVerify_refuses_a_link_at_the_output_path(t *testing.T) {
	target := t.TempDir()
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	probes := 0
	prev := probeOutputWritable
	probeOutputWritable = func(ctx context.Context, root *os.Root, name string, opts ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
		probes++
		return prev(ctx, root, name, opts...)
	}
	t.Cleanup(func() { probeOutputWritable = prev })
	logs := capture.Default(t)

	reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: link})
	if reach != nil || len(refusals) != 1 {
		t.Fatalf("Verify(output a link) = %v, %d refusals; want nil and 1", reach, len(refusals))
	}
	refusals[0].Log()
	if n := logs.CountLevel(slog.LevelError, wantLinkMsg); n != 1 {
		t.Fatalf("the refusal logged %d ERROR records %q, want 1 (logs %v)", n, wantLinkMsg, logs.Messages())
	}
	if !logs.HasAttr(wantLinkMsg, "role", "output") || !logs.HasAttr(wantLinkMsg, "path", link) {
		t.Errorf("the refusal does not name role output and the path %q (logs %v)", link, logs.Messages())
	}
	if remedy := attrOrMissing(logs, wantLinkMsg, "remediation"); !strings.Contains(remedy, "mount the directory itself at "+link) {
		t.Errorf("remediation = %q, want it to name the mount path", remedy)
	}
	if probes != 0 {
		t.Errorf("the write probe ran %d times, want none: a refused /output is never probed", probes)
	}

	if _, refusals := Verify(t.Context(), Paths{Input: link, Output: t.TempDir()}); len(refusals) != 0 || probes != 1 {
		t.Errorf("Verify(input a link to a directory) returned %d refusals and ran %d probes, want none and 1: /input follows a link", len(refusals), probes)
	}
}

// TestVerify_refuses_a_mount_path_replaced_before_the_open pins the identity
// check between the stat and os.OpenRoot: a handle on another directory than the
// one the stat judged is refused, for either volume.
// Serial (no t.Parallel): it swaps the openMountRoot package var and slog.Default().
func TestVerify_refuses_a_mount_path_replaced_before_the_open(t *testing.T) {
	for _, role := range []string{roleInput, roleOutput} {
		t.Run(role, func(t *testing.T) {
			dirs := Paths{Input: t.TempDir(), Output: t.TempDir()}
			judged, other := dirs.Input, t.TempDir()
			if role == roleOutput {
				judged = dirs.Output
			}
			prev := openMountRoot
			openMountRoot = func(path string) (*os.Root, error) {
				if path == judged {
					return os.OpenRoot(other)
				}
				return os.OpenRoot(path)
			}
			t.Cleanup(func() { openMountRoot = prev })
			logs := capture.Default(t)

			reach, refusals := Verify(t.Context(), dirs)
			if reach != nil || len(refusals) != 1 {
				t.Fatalf("Verify(%s replaced) = %v, %d refusals; want nil and 1", role, reach, len(refusals))
			}
			refusals[0].Log()
			if !logs.HasAttr(wantChangedMsg, "role", role) || !logs.HasAttr(wantChangedMsg, "path", judged) {
				t.Errorf("the refusal does not name role %s and the path %q (logs %v)", role, judged, logs.Messages())
			}
		})
	}
}

// TestVerify_returns_the_output_reach pins that Verify hands back FolderReach's
// reading of the /output handle: a folder others can list is not owner-only.
// Serial: it swaps slog.Default().
func TestVerify_returns_the_output_reach(t *testing.T) {
	out := t.TempDir()
	chmodTo(t, out, 0o755)
	_ = capture.Default(t)
	reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: out})
	if len(refusals) != 0 || reach == nil {
		t.Fatalf("Verify(output 0755) = %v, %d refusals; want a reach and none", reach, len(refusals))
	}
}

// TestFolderReach pins the folder reading: an owner-only folder reads nil, a
// folder others can list reads a reach, and a handle it cannot read reads
// ReachUnproven, whatever the filesystem (a closed root fails its open).
// Serial: it swaps slog.Default().
func TestFolderReach(t *testing.T) {
	logs := capture.Default(t)
	closed, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := closed.Close(); err != nil {
		t.Fatal(err)
	}
	if got := FolderReach(closed); got == nil || got.Kind != filesafe.ReachUnproven {
		t.Errorf("FolderReach(closed root) = %v, want ReachUnproven", got)
	}
	if logs.CountLevel(slog.LevelDebug, "the folder's reach could not be read") != 1 {
		t.Errorf("the unread reach logged no DEBUG cause (logs %v)", logs.Messages())
	}

	wide := t.TempDir()
	chmodTo(t, wide, 0o755)
	if got := openedReach(t, wide); got == nil || got.Kind != filesafe.ReachDir || got.Principals == 0 {
		t.Errorf("FolderReach(0755) = %v, want a directory reach naming who else can list it", got)
	}

	private := t.TempDir()
	chmodTo(t, private, 0o700)
	got := openedReach(t, private)
	if got != nil && got.Principals&(filesafe.PrincipalGroupBits|filesafe.PrincipalOtherBits) != 0 {
		t.Errorf("FolderReach(0700) = %v, want no group or other bits", got)
	}
	if got != nil {
		t.Skipf("this filesystem reports %v for a 0700 folder (an inherited access-control entry): the owner-only reading is not shown here", got)
	}
}

func openedReach(t *testing.T, dir string) *filesafe.Reach {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	return FolderReach(root)
}

// chmodTo sets dir's mode, skipping when the filesystem does not store it.
func chmodTo(t *testing.T, dir string, mode os.FileMode) {
	t.Helper()
	if err := os.Chmod(dir, mode); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got := fi.Mode().Perm(); got != mode {
		t.Skipf("this filesystem stored %v for a chmod to %v", got, mode)
	}
}
