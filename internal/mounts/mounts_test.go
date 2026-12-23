package mounts

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// wantVolumeMissingMsg opens the refusal Verify returns for a mount that is
// absent or is not a directory, matched as a substring of the logged record.
const wantVolumeMissingMsg = "required volume is missing or not a directory"

// verifyAndLog runs Verify on a live context and logs its refusals as main's
// runWatcher does, so a case reads the refusal records from the log capture. It
// reports whether Verify found both volumes usable.
func verifyAndLog(t *testing.T, dirs Paths) bool {
	t.Helper()
	_, refusals := Verify(t.Context(), dirs, 0o600)
	for _, r := range refusals {
		r.Log()
	}
	return len(refusals) == 0
}

// TestVerify pins the startup volume guard, the one decision in run()
// that decides between a single actionable refusal and an endless
// restart-unhealthy loop: every required mount must already exist AND be a
// directory, EVERY offender is named at ERROR with its role and a
// remediation, and a fully-mounted pair starts silently. Serial: it swaps
// slog.Default().
func TestVerify(t *testing.T) {
	existingDir := t.TempDir()
	regularFile := filepath.Join(t.TempDir(), "not-a-dir")
	if err := os.WriteFile(regularFile, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	absent := filepath.Join(t.TempDir(), "absent")

	for _, tc := range []struct {
		name       string
		wantRole   string
		wantErrSub string
		wantRemedy string
		dirs       Paths
		want       bool
	}{
		{"both mounted", "", "", "", Paths{Input: existingDir, Output: existingDir}, true},
		{"missing input", "input", "no such file", "mount ", Paths{Input: absent, Output: existingDir}, false},
		{"missing output", "output", "no such file", "mount ", Paths{Input: existingDir, Output: absent}, false},
		{"input is a regular file", "input", "path exists but is not a directory", "point that volume's source at a directory", Paths{Input: regularFile, Output: existingDir}, false},
		{"output is a regular file", "output", "path exists but is not a directory", "point that volume's source at a directory", Paths{Input: existingDir, Output: regularFile}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture.Default(t)

			got := verifyAndLog(t, tc.dirs)
			if got != tc.want {
				t.Errorf("Verify(%+v) = %v, want %v", tc.dirs, got, tc.want)
			}
			if tc.want {
				if logs.Len() != 0 {
					t.Errorf("Verify(%+v) logged %v, want silence when every volume is mounted", tc.dirs, logs.Messages())
				}
				return
			}
			const msg = wantVolumeMissingMsg
			if n := logs.CountLevel(slog.LevelError, msg); n != 1 {
				t.Fatalf("Verify(%+v) logged %d ERROR records matching %q, want exactly 1 (logs %v)",
					tc.dirs, n, msg, logs.Messages())
			}
			if !logs.AttrContains(msg, "role", tc.wantRole) {
				t.Errorf("Verify(%+v) ERROR does not name role %q (logs %v)", tc.dirs, tc.wantRole, logs.Messages())
			}
			// The two causes need different REMEDIES as well as different causes: an
			// absent path is a missing mount, while a path that exists and is not a
			// directory is a mount whose SOURCE is the wrong kind of object, so repeating
			// the mount-it advice would send the operator to redo what they already did.
			if !logs.AttrContains(msg, "remediation", tc.wantRemedy) {
				t.Errorf("Verify(%+v) ERROR remediation does not name the action this cause calls for (%q) (logs %v)",
					tc.dirs, tc.wantRemedy, logs.Messages())
			}
			// The two causes need different remedies — a missing mount versus a
			// bind-mounted FILE — so the error attr must distinguish them. It
			// carried error=<nil> for the non-directory case before the
			// substitution in openMount, which is unactionable.
			if !logs.AttrContains(msg, "error", tc.wantErrSub) {
				t.Errorf("Verify(%+v) ERROR attr does not name the cause %q (logs %v)", tc.dirs, tc.wantErrSub, logs.Messages())
			}
		})
	}
}

// TestVerify_names_every_missing_volume pins the whole point of the
// all-offenders sweep: an operator who omitted the volumes block entirely has
// both mounts missing, and a report naming only /input costs a restart to
// discover /output. Serial: it swaps slog.Default().
func TestVerify_names_every_missing_volume(t *testing.T) {
	absentInput := filepath.Join(t.TempDir(), "absent-input")
	absentOutput := filepath.Join(t.TempDir(), "absent-output")

	logs := capture.Default(t)

	if ready := verifyAndLog(t, Paths{Input: absentInput, Output: absentOutput}); ready {
		t.Fatal("Verify(both absent) = true, want false")
	}
	const msg = wantVolumeMissingMsg
	if n := logs.CountLevel(slog.LevelError, msg); n != 2 {
		t.Fatalf("Verify(both absent) logged %d ERROR records matching %q, want 2 so one start attempt names the whole misconfiguration (logs %v)",
			n, msg, logs.Messages())
	}
	for _, role := range []string{"input", "output"} {
		if !logs.AttrContains(msg, "role", role) {
			t.Errorf("Verify(both absent) ERROR set does not name role %q (logs %v)", role, logs.Messages())
		}
	}
}

// TestVerify_refuses_a_volume_it_cannot_open pins the third refusal leg of
// the startup guard, the one whose remediation differs from the other two: a
// mount that EXISTS as a directory but cannot be opened by the running UID is a
// permissions problem on the host directory, so the operator must be told to
// grant that UID access, not to mount a path they already mounted.
// Serial (no t.Parallel): it swaps the openMountRoot package var and
// slog.Default().
func TestVerify_refuses_a_volume_it_cannot_open(t *testing.T) {
	existing, blocked := t.TempDir(), t.TempDir()

	prev := openMountRoot
	openMountRoot = func(path string) (*os.Root, error) {
		if path == blocked {
			return nil, &fs.PathError{Op: "openat", Path: path, Err: fs.ErrPermission}
		}
		return prev(path)
	}
	t.Cleanup(func() { openMountRoot = prev })

	logs := capture.Default(t)

	ready := verifyAndLog(t, Paths{Input: existing, Output: blocked})

	if ready {
		t.Fatalf("Verify(%q unopenable) = true, want false: starting anyway converts nothing and restart-loops on a condition a restart cannot clear", blocked)
	}
	const msg = "required volume cannot be opened by this container's user; refusing to start"
	if n := logs.CountLevel(slog.LevelError, msg); n != 1 {
		t.Fatalf("Verify(%q unopenable) logged %d ERROR records matching %q, want exactly 1 (logs %v)",
			blocked, n, msg, logs.Messages())
	}
	if !logs.HasAttr(msg, "role", "output") {
		t.Errorf("the refusal does not name the offending role, so an operator cannot tell which mount to fix (logs %v)", logs.Messages())
	}
	if !logs.HasAttr(msg, "path", blocked) {
		t.Errorf("the refusal does not name the unopenable path (logs %v)", logs.Messages())
	}
	if !logs.AttrContains(msg, "remediation", "grant the UID") {
		t.Errorf("the refusal gives no ownership remediation, so a permission problem reads as a missing mount (logs %v)", logs.Messages())
	}
	// The access named is the access the VOLUME needs, not the access this open
	// wanted: granting /output read-only clears this refusal and then fails the write
	// probe and every bundle on the next start, so the operator acts twice.
	if !logs.AttrContains(msg, "remediation", "read and write access") {
		t.Errorf("the /output refusal does not ask for write access, so an operator who follows it hits the write probe next (logs %v)", logs.Messages())
	}
	if n := logs.Count(wantVolumeMissingMsg); n != 0 {
		t.Errorf("an unopenable mount produced %d %q records, want 0: that wording tells the operator to mount a path they already mounted (logs %v)",
			n, wantVolumeMissingMsg, logs.Messages())
	}
}

// TestVerify_asks_only_for_read_access_on_the_input_volume is the other half of the
// access split the sibling above pins for /output. /input is mounted read-only in the
// README's Volumes table and this app never writes to it, so a refusal that asked for
// write access there would have the operator loosen a mount that is correctly tight --
// and on a host directory they may not own, that is advice they cannot act on at all.
// Serial (no t.Parallel): it swaps the openMountRoot package var and slog.Default().
func TestVerify_asks_only_for_read_access_on_the_input_volume(t *testing.T) {
	blocked, existing := t.TempDir(), t.TempDir()

	prev := openMountRoot
	openMountRoot = func(path string) (*os.Root, error) {
		if path == blocked {
			return nil, &fs.PathError{Op: "openat", Path: path, Err: fs.ErrPermission}
		}
		return prev(path)
	}
	t.Cleanup(func() { openMountRoot = prev })

	logs := capture.Default(t)

	if verifyAndLog(t, Paths{Input: blocked, Output: existing}) {
		t.Fatalf("Verify(%q unopenable) = true, want false", blocked)
	}
	const msg = "required volume cannot be opened by this container's user; refusing to start"
	if !logs.HasAttr(msg, "role", "input") {
		t.Fatalf("the refusal does not name the input role, so this case asserts nothing about it (logs %v)", logs.Messages())
	}
	if !logs.AttrContains(msg, "remediation", "grant the UID in the container's `user:` read access") {
		t.Errorf("the /input refusal does not ask for read access alone (logs %v)", logs.Messages())
	}
}

// TestVerify_runs_the_output_write_probe pins the wiring the guard's collapse created:
// the write probe used to be a second call main made against the handle Open returned,
// and it is now a statement inside Verify, so no caller can observe that it still
// happens. Without this case, deleting that call leaves the suite green — the success
// row above asserts silence, which is what a Verify that never probes also produces.
// Serial (no t.Parallel): it swaps the probeOutputWritable package var and slog.Default().
func TestVerify_runs_the_output_write_probe(t *testing.T) {
	dir := t.TempDir()
	stubOutputProbe(t, filesafe.ProbeResult{
		Dir: dir, Phase: filesafe.ProbePhaseCreate, Err: fs.ErrPermission,
	}, nil)
	logs := capture.Default(t)

	if !verifyAndLog(t, Paths{Input: dir, Output: dir}) {
		t.Fatalf("Verify(%q) = false, want true: no probe outcome may fail startup", dir)
	}
	if n := logs.CountLevel(slog.LevelWarn, wantOutputNotWritableMsg); n != 1 {
		t.Errorf("Verify logged %d %q WARN records, want 1: the write probe is no longer wired into the"+
			" startup guard (logs %v)", n, wantOutputNotWritableMsg, logs.Messages())
	}
}

// TestWarnOutputNotWritable_reports_failed_probe pins the startup probe's only
// output: the volume guard proves /output is a directory this UID can OPEN, so this
// WARN is the sole immediate signal that it cannot be WRITTEN. A scan whose
// bundles are all current writes nothing and still reports healthy, so without
// this record the misconfiguration surfaces only at the next renewal.
//
// This case runs the REAL library probe, so the app's mapping is pinned against
// filesafe's actual outcome and not only against the stub below. The probe is
// failed by opening the confined handle and then deleting the directory under it:
// the handle stays valid and every create through it fails ENOENT, which no UID
// bypasses. (That replaces the previous regular-file construction for the same
// reason it replaced a chmod-0500 directory — the suite can run as uid 0 — and a
// regular file is no longer usable at all, since an *os.Root can only be opened
// on a directory.) Not parallel: it swaps the process-global slog default.
func TestWarnOutputNotWritable_reports_failed_probe(t *testing.T) {
	blocked := filepath.Join(t.TempDir(), "output-gone")
	if err := os.Mkdir(blocked, 0o750); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(blocked)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	logs := capture.Default(t)

	warnOutputNotWritable(t.Context(), root, 0o600)

	const msg = wantOutputNotWritableMsg
	if n := logs.CountLevel(slog.LevelWarn, msg); n != 1 {
		t.Fatalf("warnOutputNotWritable(%q) logged %d WARN records matching %q, want 1 (logs %v)",
			blocked, n, msg, logs.Messages())
	}
	if !logs.HasAttr(msg, "path", blocked) {
		t.Errorf("warnOutputNotWritable(%q) did not identify the unusable output path (logs %v)",
			blocked, logs.Messages())
	}
	if !logs.AttrContains(msg, "remediation", "chown the host directory") {
		t.Errorf("warnOutputNotWritable(%q) gave no ownership remediation (logs %v)",
			blocked, logs.Messages())
	}
	// The stage is what tells an operator WHICH refusal they are looking at, now
	// that the probe walks the whole create/write/flush/close/unlink ladder instead
	// of the create alone.
	if !logs.HasAttr(msg, "stage", filesafe.ProbePhaseCreate.String()) {
		t.Errorf("warnOutputNotWritable(%q) does not name the failing probe stage (logs %v)",
			blocked, logs.Messages())
	}
}

// wantOutputNotWritableMsg is the operator-visible refusal message. It is spelled
// out again rather than imported from main.go for the same reason the case above
// keeps its own copy: the wording is the contract an operator (and the README's
// alerting section) reads, so the tests assert the literal text.
const wantOutputNotWritableMsg = "the output volume is not writable by the running UID, so no PFX can be produced; " +
	"a scan whose bundles are all current still reports healthy, so this would otherwise " +
	"surface only at the next renewal"

// stubOutputProbe substitutes the probe seam for one test and restores it. The
// stub is how the stages a temp directory cannot produce — a volume that accepts
// and flushes the bytes and then refuses the unlink, a deferred write error that
// surfaces only at close — get exercised at all; they are precisely the
// misconfigurations this WARN set exists for.
func stubOutputProbe(t *testing.T, res filesafe.ProbeResult, err error) {
	t.Helper()
	prev := probeOutputWritable
	probeOutputWritable = func(context.Context, *os.Root, string, ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
		return res, err
	}
	t.Cleanup(func() { probeOutputWritable = prev })
}

// TestWarnOutputNotWritable_probes_with_the_file_mode pins that the startup probe
// asks for the mode it is given, the mode every converted file is written at, so
// its reach is what a converted file there gets, with the quiet logger and no
// folder creation. The options the probe receives are replayed through a real
// write, because a WriteOption is opaque: the file that write leaves behind is
// what those options mean.
//
// Serial (no t.Parallel): it swaps the probe seam.
func TestWarnOutputNotWritable_probes_with_the_file_mode(t *testing.T) {
	for _, mode := range []os.FileMode{0o600, 0o640} {
		t.Run(mode.String(), func(t *testing.T) {
			dir := t.TempDir()
			root, err := os.OpenRoot(dir)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = root.Close() })
			prev := probeOutputWritable
			var got []filesafe.WriteOption
			probeOutputWritable = func(_ context.Context, _ *os.Root, _ string, opts ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
				got = opts
				return filesafe.ProbeResult{Dir: dir}, nil
			}
			t.Cleanup(func() { probeOutputWritable = prev })

			warnOutputNotWritable(t.Context(), root, mode)

			if !slices.Contains(got, filesafe.WriteOption(quiet)) {
				t.Errorf("warnOutputNotWritable probed without the quiet logger option: filesafe would report the probe's reach a second time")
			}
			// filesafe returns ErrModeNotStored from a probe only when a mkdir option asks
			// it to create a folder; replayed into a missing folder, these options must not.
			if _, err := filesafe.WriteFileInRoot(t.Context(), root, "missing/replay", []byte("x"), got...); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a write with the probe's options into a missing folder = %v, want fs.ErrNotExist: the probe asks filesafe to create folders, the one case where it can refuse with ErrModeNotStored", err)
			}
			if _, err := os.Stat(filepath.Join(dir, "missing")); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the replay created the folder %q (stat %v)", "missing", err)
			}
			if _, err := filesafe.WriteFileInRoot(t.Context(), root, "replay", []byte("x"), got...); err != nil {
				t.Fatalf("Setup: WriteFileInRoot(replay) with the probe's options: %v", err)
			}
			info, err := os.Stat(filepath.Join(dir, "replay"))
			if err != nil {
				t.Fatalf("Setup: Stat(replay): %v", err)
			}
			if perm := info.Mode().Perm(); perm != mode {
				t.Errorf("warnOutputNotWritable(%v) probed with options that write mode %v, want %v: the probe must"+
					" ask for the mode every converted file is written at", mode, perm, mode)
			}
		})
	}
}

// TestWarnOutputNotWritable_maps_every_probe_stage_to_its_own_warning pins the
// whole outcome ladder onto the operator's warnings, and the two properties that
// make the probe warn-and-continue:
//
//   - No probe outcome fails startup. warnOutputNotWritable returns nothing (a
//     compile-time property of its call site in Verify), and no leg emits an ERROR
//     record, the level this app reserves for the conditions it refuses to start on.
//   - The refusal and the two teardown failures stay THREE distinguishable
//     records. Folding the close and remove outcomes into the create warning hides
//     a volume that writes bundles fine and only denies cleanup; the stage-to-
//     message mapping below is what such a regression would break.
//
// Serial (no t.Parallel): it swaps the process-global slog default and the seam.
func TestWarnOutputNotWritable_maps_every_probe_stage_to_its_own_warning(t *testing.T) {
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })

	const leakedName = ".atomicfile-1234567890.tmp"
	leakedPath := filepath.Join(dir, leakedName)

	for _, tc := range []struct {
		probeErr    error
		wantAttrs   map[string]string
		name        string
		wantMsg     string
		wantAbsent  string
		res         filesafe.ProbeResult
		wantWarns   int
		wantRecords int
	}{
		{
			name: "every stage passed is silent",
			res:  filesafe.ProbeResult{Dir: dir, Name: leakedName},
		},
		{
			name: "a refused create reports the volume as not writable",
			res: filesafe.ProbeResult{
				Dir: dir, Phase: filesafe.ProbePhaseCreate, Err: fs.ErrPermission,
			},
			wantMsg:     wantOutputNotWritableMsg,
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs: map[string]string{
				"role": "output", "path": dir,
				"stage": filesafe.ProbePhaseCreate.String(),
			},
			// Nothing was durably written, so there is no probe file to reclaim and the
			// sweep sentence would send an operator after a file that does not exist.
			wantAbsent: "cleanup",
		},
		{
			name: "a refused write that also leaked names the leftover",
			res: filesafe.ProbeResult{
				Dir: dir, Name: leakedName, Phase: filesafe.ProbePhaseWrite,
				Err: fs.ErrPermission, Leaked: true,
			},
			wantMsg:     wantOutputNotWritableMsg,
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs: map[string]string{
				"stage": filesafe.ProbePhaseWrite.String(), "leaked_probe": leakedPath,
				"cleanup": staleTempRemediation,
				"remediation": "the directory entry was accepted and the data was not, so this is not an ownership problem: " +
					"check free space and any quota on the filesystem backing " + dir,
			},
		},
		{
			name: "a refused flush is not an ownership problem",
			res: filesafe.ProbeResult{
				Dir: dir, Name: leakedName, Phase: filesafe.ProbePhaseSync,
				Err: errors.New("disk quota exceeded"),
			},
			wantMsg:     wantOutputNotWritableMsg,
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs: map[string]string{
				"stage": filesafe.ProbePhaseSync.String(),
				"remediation": "the directory entry was accepted and the data was not, so this is not an ownership problem: " +
					"check free space and any quota on the filesystem backing " + dir,
			},
			wantAbsent: "cleanup",
		},
		{
			name: "a close failure keeps its own message",
			res: filesafe.ProbeResult{
				Dir: dir, Name: leakedName, Phase: filesafe.ProbePhaseClose,
				Err: errors.New("input/output error"),
			},
			wantMsg:     "failed to close the output write probe",
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs: map[string]string{
				"path": leakedPath, "stage": filesafe.ProbePhaseClose.String(),
			},
			// The probe file WAS removed here, so the sweep remediation must not fire:
			// it is keyed on ProbeResult.Leaked, not on the stage.
			wantAbsent: "remediation",
		},
		{
			name: "a close failure that leaked keeps the sweep remediation",
			res: filesafe.ProbeResult{
				Dir: dir, Name: leakedName, Phase: filesafe.ProbePhaseClose,
				Err: errors.New("input/output error"), Leaked: true,
			},
			wantMsg:     "failed to close the output write probe",
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs:   map[string]string{"remediation": staleTempRemediation},
		},
		{
			name: "a refused unlink keeps its own message and the sweep remediation",
			res: filesafe.ProbeResult{
				Dir: dir, Name: leakedName, Phase: filesafe.ProbePhaseRemove,
				Err: fs.ErrPermission, Leaked: true,
			},
			wantMsg:     "failed to remove the output write probe",
			wantWarns:   1,
			wantRecords: 1,
			wantAttrs: map[string]string{
				"path": leakedPath, "remediation": staleTempRemediation,
			},
		},
		{
			// "The probe was not attempted" says nothing about /output either way, so it
			// must not print the diagnosis an operator would act on — and must not
			// vanish either.
			name:        "a probe that was not attempted is not the not-writable diagnosis",
			probeErr:    errors.New("filesafe: context canceled"),
			wantRecords: 1,
			wantAttrs:   map[string]string{"path": dir},
			wantAbsent:  "remediation",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			stubOutputProbe(t, tc.res, tc.probeErr)
			logs := capture.Default(t)

			warnOutputNotWritable(t.Context(), root, 0o600)

			if got := logs.Len(); got != tc.wantRecords {
				t.Fatalf("warnOutputNotWritable logged %d records, want %d (logs %v)",
					got, tc.wantRecords, logs.Messages())
			}
			if got := logs.CountLevel(slog.LevelWarn, ""); got != tc.wantWarns {
				t.Errorf("warnOutputNotWritable logged %d WARN records, want %d (logs %v)",
					got, tc.wantWarns, logs.Messages())
			}
			if got := logs.CountLevel(slog.LevelError, ""); got != 0 {
				t.Errorf("warnOutputNotWritable logged %d ERROR records, want 0: a probe outcome must never read as a refusal to start (logs %v)",
					got, logs.Messages())
			}
			if tc.wantMsg != "" && logs.CountLevel(slog.LevelWarn, tc.wantMsg) != 1 {
				t.Fatalf("warnOutputNotWritable did not emit the %q WARN (logs %v)", tc.wantMsg, logs.Messages())
			}
			for key, want := range tc.wantAttrs {
				if !logs.HasAttr(capture.Message(tc.wantMsg), capture.AttrName(key), want) {
					t.Errorf("warnOutputNotWritable %q record: attr %q = %q, want %q (logs %v)",
						tc.wantMsg, key, attrOrMissing(logs, tc.wantMsg, key), want, logs.Messages())
				}
			}
			if tc.wantAbsent != "" {
				if got, ok := logs.AttrValue(capture.Message(tc.wantMsg), capture.AttrName(tc.wantAbsent)); ok {
					t.Errorf("warnOutputNotWritable %q record carries attr %q = %q, want it absent",
						tc.wantMsg, tc.wantAbsent, got)
				}
			}
		})
	}
}

// attrOrMissing renders an attr for a failure message, or reports it as absent.
func attrOrMissing(logs *capture.Recorder, msgSub, key string) string {
	if got, ok := logs.AttrValue(capture.Message(msgSub), capture.AttrName(key)); ok {
		return got
	}
	return "<absent>"
}

// TestVerify_returns_its_refusals_unlogged pins the split main's stop rule needs:
// Verify hands an offending mount to its caller and logs nothing itself, so a stop
// that landed during the check ends the start with no refusal record (each one
// fires CertConverterStartupRefused). Log writes the record the caller chooses to
// emit. Serial (no t.Parallel): it swaps slog.Default().
func TestVerify_returns_its_refusals_unlogged(t *testing.T) {
	absent := filepath.Join(t.TempDir(), "absent")
	logs := capture.Default(t)

	reach, refusals := Verify(t.Context(), Paths{Input: t.TempDir(), Output: absent}, 0o600)
	if reach != nil {
		t.Errorf("Verify(missing output) returned the reach %v, want nil beside a refusal", reach)
	}
	if len(refusals) != 1 {
		t.Fatalf("Verify(missing output) returned %d refusals, want 1", len(refusals))
	}
	if logs.Len() != 0 {
		t.Fatalf("Verify logged %v itself, want nothing until its caller logs the refusal", logs.Messages())
	}
	refusals[0].Log()
	if n := logs.CountLevel(slog.LevelError, wantVolumeMissingMsg); n != 1 {
		t.Errorf("Refusal.Log wrote %d ERROR records matching %q, want 1 (logs %v)", n, wantVolumeMissingMsg, logs.Messages())
	}
	if !logs.HasAttr(wantVolumeMissingMsg, "role", "output") {
		t.Errorf("the logged refusal does not name the output role (logs %v)", logs.Messages())
	}
}

// TestVerify_probes_on_the_callers_context pins that the write probe runs on the
// context Verify is given, main's stop signal, so a stop that already landed skips
// the probe. Serial (no t.Parallel): it swaps the probe seam and slog.Default().
func TestVerify_probes_on_the_callers_context(t *testing.T) {
	dir := t.TempDir()
	prev := probeOutputWritable
	called, gotErr := false, error(nil)
	probeOutputWritable = func(ctx context.Context, _ *os.Root, _ string, _ ...filesafe.WriteOption) (filesafe.ProbeResult, error) {
		called, gotErr = true, ctx.Err()
		return filesafe.ProbeResult{Dir: dir}, nil
	}
	t.Cleanup(func() { probeOutputWritable = prev })
	_ = capture.Default(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, refusals := Verify(ctx, Paths{Input: dir, Output: dir}, 0o600); len(refusals) != 0 {
		t.Fatalf("Verify(%q) returned %d refusals, want none", dir, len(refusals))
	}
	if !called || !errors.Is(gotErr, context.Canceled) {
		t.Errorf("the write probe ran %v and saw ctx.Err() = %v, want context.Canceled from the stopped context Verify was given", called, gotErr)
	}
}
