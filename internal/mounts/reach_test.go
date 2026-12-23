package mounts

import (
	"context"
	"errors"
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

	reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: link}, 0o600)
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

	if _, refusals := Verify(t.Context(), Paths{Input: link, Output: t.TempDir()}, 0o600); len(refusals) != 0 || probes != 1 {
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

			reach, refusals := Verify(t.Context(), dirs, 0o600)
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

// TestVerify_returns_the_probe_reach pins that Verify hands back the reach of
// the probe file, what a converted file written at the /output root publishes.
// Serial (no t.Parallel): it swaps the probe seam and slog.Default().
func TestVerify_returns_the_probe_reach(t *testing.T) {
	dir := t.TempDir()
	want := &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalOwningGroup}
	prev := probeOutputWritable
	probeOutputWritable = func(context.Context, *os.Root, string, ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
		return filesafe.ProbeResult{Dir: dir, Reach: want}, nil
	}
	t.Cleanup(func() { probeOutputWritable = prev })
	logs := capture.Default(t)

	reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: dir}, 0o600)
	if len(refusals) != 0 || reach != want {
		t.Fatalf("Verify = %v, %d refusals; want the probe's reach %v and none", reach, len(refusals), want)
	}
	if logs.Len() != 0 {
		t.Errorf("Verify logged %v, want nothing: the probe's reach is the caller's to report", logs.Messages())
	}
}

// TestVerify_probes_at_the_mode_it_is_given pins that Verify hands its mode to
// the start probe: the options the probe receives, replayed through a real
// write, leave a file at that mode.
// Serial (no t.Parallel): it swaps the probe seam.
func TestVerify_probes_at_the_mode_it_is_given(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o640} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			var got []filesafe.WriteOption
			prev := probeOutputWritable
			probeOutputWritable = func(_ context.Context, _ *os.Root, _ string, opts ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
				got = opts
				return filesafe.ProbeResult{Dir: dir}, nil
			}
			t.Cleanup(func() { probeOutputWritable = prev })

			if _, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: dir}, mode); len(refusals) != 0 {
				t.Fatalf("Verify returned %d refusals, want none", len(refusals))
			}
			root, err := os.OpenRoot(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			if _, err := filesafe.WriteFileInRoot(t.Context(), root, "replay", []byte("x"), got...); err != nil {
				t.Fatalf("Setup: WriteFileInRoot(replay) with the probe's options: %v", err)
			}
			info, err := root.Stat("replay")
			if err != nil {
				t.Fatalf("Setup: Stat(replay): %v", err)
			}
			if perm := info.Mode().Perm(); perm != mode {
				t.Errorf("Verify(%v) probed with options that write mode %v, want %v", mode, perm, mode)
			}
		})
	}
}

// TestVerify_the_real_probe_reads_the_mode_it_wrote pins the real probe, not
// only its options: on a folder only its owner can enter, a 0600 probe file
// reads owner-only, and a 0640 one reads its owning group, by list or by mode
// bits, and nothing else. A filesystem that does not show the reach skips.
func TestVerify_the_real_probe_reads_the_mode_it_wrote(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		mode os.FileMode
		want filesafe.PrincipalClass // 0 for owner-only
	}{
		{0o600, 0},
		{0o640, filesafe.PrincipalOwningGroup | filesafe.PrincipalGroupBits},
	} {
		t.Run(tc.mode.String(), func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			if err := os.Chmod(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: dir}, tc.mode)
			if len(refusals) != 0 {
				t.Fatalf("Verify returned %d refusals, want none", len(refusals))
			}
			if reach != nil && reach.Kind == filesafe.ReachUnproven {
				t.Skipf("this filesystem does not show a file's reach (%v)", reach)
			}
			switch {
			case tc.want == 0 && reach != nil:
				t.Errorf("Verify(%v) = reach %v, want owner-only", tc.mode, reach)
			case tc.want != 0 && (reach == nil || reach.Kind != filesafe.ReachFile || reach.Principals&^tc.want != 0):
				t.Errorf("Verify(%v) = reach %v, want a file only its owning group reaches", tc.mode, reach)
			}
		})
	}
}

// TestVerify_reports_no_probe_outcome_after_a_stop pins that a probe that failed
// while a stop landed reports no warning: the start ends as a shutdown.
// Serial (no t.Parallel): it swaps the probe seam and slog.Default().
func TestVerify_reports_no_probe_outcome_after_a_stop(t *testing.T) {
	dir := t.TempDir()
	ctx, cancel := context.WithCancel(t.Context())
	prev := probeOutputWritable
	probeOutputWritable = func(context.Context, *os.Root, string, ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
		cancel()
		return filesafe.ProbeResult{Dir: dir, Phase: filesafe.ProbePhaseSync, Err: errors.New("input/output error")}, nil
	}
	t.Cleanup(func() { probeOutputWritable = prev })
	logs := capture.Default(t)

	if _, refusals := Verify(ctx, Paths{Input: t.TempDir(), Output: dir}, 0o600); len(refusals) != 0 {
		t.Fatalf("Verify returned %d refusals, want none", len(refusals))
	}
	if n := logs.CountLevel(slog.LevelWarn, wantOutputNotWritableMsg); n != 0 {
		t.Errorf("a probe that failed during a stop logged %d warnings, want none (logs %v)", n, logs.Messages())
	}
}

// TestOpenOutput_refuses_what_the_start_check_refuses pins that every scan opens
// /output with the start check's refusals: a link, something other than a
// directory, and a directory replaced between the check and the open. Each
// error renders no path.
// Serial (no t.Parallel): it swaps the openMountRoot package var.
func TestOpenOutput_refuses_what_the_start_check_refuses(t *testing.T) {
	base := t.TempDir()
	link := filepath.Join(base, "link")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(base, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	replaced := t.TempDir()
	prev := openMountRoot
	openMountRoot = func(path string) (*os.Root, error) {
		if path == replaced {
			return os.OpenRoot(t.TempDir())
		}
		return os.OpenRoot(path)
	}
	t.Cleanup(func() { openMountRoot = prev })

	for _, tc := range []struct {
		name, path string
		fault      volumeFault
	}{
		{"a link", link, faultLinked},
		{"a file", file, faultNotDirectory},
		{"a missing path", filepath.Join(base, "absent"), faultMissing},
		{"a directory replaced before the open", replaced, faultChanged},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, err := OpenOutput(tc.path)
			if err == nil {
				_ = root.Close()
				t.Fatalf("OpenOutput(%s) opened it, want a refusal", tc.name)
			}
			var got *volumeError
			if !errors.As(err, &got) || got.fault != tc.fault {
				t.Errorf("OpenOutput(%s) = %v, want fault %d", tc.name, err, tc.fault)
			}
			if strings.Contains(err.Error(), base) || strings.Contains(err.Error(), replaced) {
				t.Errorf("OpenOutput(%s)'s error %q renders the path", tc.name, err)
			}
		})
	}
	root, err := OpenOutput(t.TempDir())
	if err != nil {
		t.Fatalf("OpenOutput(a directory) = %v, want it opened", err)
	}
	_ = root.Close()
}
