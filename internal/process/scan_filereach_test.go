package process

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"syscall"
	"testing"

	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/go/filesafe"
)

var (
	groupReach = &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalGroupBits}
	otherReach = &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits}
)

// stubWriteReach makes every write report *reach as the written file's reach
// and *durable as its durability; the write itself still runs.
func stubWriteReach(t *testing.T, reach **filesafe.Reach, durable *bool) {
	t.Helper()
	prev := writeFileInRoot
	writeFileInRoot = func(ctx context.Context, root *os.Root, name string, data []byte, opts ...filesafe.WriteOption) (filesafe.Result, error) {
		res, err := prev(ctx, root, name, data, opts...)
		if err == nil {
			res.Reach, res.Durable = *reach, *durable
		}
		return res, err
	}
	t.Cleanup(func() { writeFileInRoot = prev })
}

// stubFoundReach makes every file a scan finds in /output read *reach, or fail
// with *err.
func stubFoundReach(t *testing.T, reach **filesafe.Reach, err *error) {
	t.Helper()
	prev := checkDataFile
	checkDataFile = func(*os.File) (*filesafe.Reach, error) { return *reach, *err }
	t.Cleanup(func() { checkDataFile = prev })
}

// TestScannerRun_reports_the_file_reach_as_one_standing_condition pins the
// data_reach_wide instance over the files the app writes: the write's reach is
// the file's reading, a file found again reads its own reach, the WARN is
// logged when the instance begins and when its grant changes, DEBUG while it
// holds, and one clear record once every file reads owner-only.
// Serial: it swaps slog.Default() and the write and check seams.
func TestScannerRun_reports_the_file_reach_as_one_standing_condition(t *testing.T) {
	written, durable := groupReach, true
	stubWriteReach(t, &written, &durable)
	found, foundErr := groupReach, error(nil)
	stubFoundReach(t, &found, &foundErr)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	logs := captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})

	res := runScans(t, scanner, 2)
	if res.FileReach == nil || res.FileReach.Grant != grantGroup || res.FileReach.First != "live.pfx" || res.FileReach.Files != 1 {
		t.Fatalf("FileReach = %+v, want grant group on live.pfx, 1 file", res.FileReach)
	}
	if w, d := logs.CountLevel(slog.LevelWarn, fileReachMsg), countRecords(logs, slog.LevelDebug, fileReachMsg, "files", "1"); w != 1 || d != 1 {
		t.Errorf("two scans over one reading logged %d WARNs and %d standing DEBUGs, want 1 and 1; log = %q", w, d, logs.Messages())
	}
	for key, want := range map[string]string{
		"condition": condDataReachWide, "id": FileReachID, "path_kind": FileReachKind,
		"grant": grantGroup, "reach": groupReach.String(), "first": "live.pfx", "files": "1",
	} {
		if countRecords(logs, slog.LevelWarn, fileReachMsg, key, want) != 1 {
			t.Errorf("the WARN does not carry %s=%s; log = %q", key, want, logs.Messages())
		}
	}

	if countRecords(logs, slog.LevelDebug, fileReachMsg, "path", "live.pfx") == 0 {
		t.Errorf("no per-file DEBUG reading for live.pfx; log = %q", logs.Messages())
	}

	found = otherReach
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.Grant != grantOther {
		t.Fatalf("after the found file widened FileReach = %+v, want grant other", res.FileReach)
	}
	if got := countRecords(logs, slog.LevelWarn, fileReachMsg, "grant", grantOther); got != 1 {
		t.Errorf("a changed grant logged %d WARNs naming it, want 1; log = %q", got, logs.Messages())
	}

	found = nil
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("an owner-only file reports FileReach %+v, want nil", res.FileReach)
	}
	if !logs.HasAttr(standingClearedMsg, "condition", condDataReachWide) {
		t.Errorf("an owner-only reading logged no clear record; log = %q", logs.Messages())
	}
}

// TestScannerRun_the_probe_prediction_holds_until_a_complete_scan pins the start
// seed: New logs the probe's reach at once, with no file, a scan that could not
// open /output carries it, and the first scan that runs to the end replaces it
// with its own readings.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_the_probe_prediction_holds_until_a_complete_scan(t *testing.T) {
	var written *filesafe.Reach
	durable := true
	stubWriteReach(t, &written, &durable)
	in := t.TempDir()
	writeSelfSignedPair(t, in, "live")
	missing := filepath.Join(t.TempDir(), "output")
	logs := captureLogs(t)

	scanner := newVerdictScanner(in, missing, Options{ProbeReach: groupReach, Layout: outputpolicy.LayoutMirror})
	if got := countRecords(logs, slog.LevelWarn, fileReachMsg, "files", "0"); got != 1 || countRecords(logs, slog.LevelWarn, fileReachMsg, "first", "") != 0 {
		t.Errorf("New with a wide probe logged %d WARNs with no file, want 1 and no first file: the warning must not wait for a scan; log = %q", got, logs.Messages())
	}
	if seed := scanner.FileReach(); seed == nil || seed.Grant != grantGroup || seed.Files != 0 {
		t.Errorf("FileReach() before the first scan = %+v, want the probe's grant group with no file", seed)
	}
	res, err := scanner.Run(t.Context())
	if err == nil || res.Outcome != OutcomeAborted || res.FileReach == nil || res.FileReach.Grant != grantGroup {
		t.Fatalf("Run(output missing) = %v, outcome %v, FileReach %+v; want an aborted scan carrying the probe's prediction", err, res.Outcome, res.FileReach)
	}

	if err := os.Mkdir(missing, 0o700); err != nil {
		t.Fatal(err)
	}
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("a complete scan that wrote an owner-only file reports FileReach %+v, want nil: its readings replace the prediction", res.FileReach)
	}
	if !logs.HasAttr(standingClearedMsg, "condition", condDataReachWide) {
		t.Errorf("the replaced prediction logged no clear record; log = %q", logs.Messages())
	}
}

// TestScannerRun_a_file_it_does_not_own_gets_no_reading pins the ErrNotOwned
// branch: a found file the app's user does not own is not its file, so it gets no
// reading and a reading it had is dropped, while a check that merely failed keeps
// the last reading.
// Serial: it swaps slog.Default() and the write and check seams.
func TestScannerRun_a_file_it_does_not_own_gets_no_reading(t *testing.T) {
	written, durable := groupReach, true
	stubWriteReach(t, &written, &durable)
	found, foundErr := groupReach, error(nil)
	stubFoundReach(t, &found, &foundErr)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	if res := runScans(t, scanner, 1); res.FileReach == nil {
		t.Fatal("Setup: the first scan's write left no reading")
	}
	foundErr = syscall.EIO
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.Grant != grantGroup {
		t.Errorf("a reach check that failed = FileReach %+v, want the file's last reading, grant group", res.FileReach)
	}
	found, foundErr = nil, nil
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Fatalf("an owner-only reading = FileReach %+v, want nil", res.FileReach)
	}
	foundErr = syscall.EIO
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("a reach check that failed after an owner-only reading = FileReach %+v, want nil: the last reading stands", res.FileReach)
	}
	found, foundErr = groupReach, nil
	if res := runScans(t, scanner, 1); res.FileReach == nil {
		t.Fatal("Setup: the widened file left no reading")
	}
	foundErr = &filesafe.NotOwnedError{Owner: 4242}
	if res := runScans(t, scanner, 1); res.FileReach != nil || res.Unchanged != 1 || res.Converted != 0 {
		t.Errorf("a found file not owned by the app = FileReach %+v, Unchanged %d, Converted %d; want nil, 1, 0: its content is still judged current", res.FileReach, res.Unchanged, res.Converted)
	}
}

// TestScannerRun_a_file_gone_drops_its_reading pins artifactGone: when the file
// at an artifact's name is replaced by something no write can replace, its
// reading goes with it.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_a_file_gone_drops_its_reading(t *testing.T) {
	written, durable := groupReach, true
	stubWriteReach(t, &written, &durable)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	if res := runScans(t, scanner, 1); res.FileReach == nil {
		t.Fatal("Setup: the first scan's write left no reading")
	}
	artifact := filepath.Join(out, "live.pfx")
	if err := os.Remove(artifact); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(artifact, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(artifact, "keep"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	res, _ := scanner.Run(t.Context())
	if res.FileReach != nil {
		t.Errorf("a folder at the artifact's name reports FileReach %+v, want nil: the app's file is gone", res.FileReach)
	}
}

// TestScannerRun_an_orphan_removed_drops_its_reading pins the reaper's side: an
// artifact the sync lifecycle removes takes its reading with it, through the
// whole-tree scan that removed it.
// Serial: it swaps slog.Default() and the write and check seams.
func TestScannerRun_an_orphan_removed_drops_its_reading(t *testing.T) {
	written, durable := groupReach, true
	stubWriteReach(t, &written, &durable)
	var found *filesafe.Reach
	var foundErr error
	stubFoundReach(t, &found, &foundErr)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	writeSelfSignedPair(t, in, "kept")
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Lifecycle: outputpolicy.LifecycleSync, Layout: outputpolicy.LayoutMirror})
	if res := runScans(t, scanner, 1); res.FileReach == nil {
		t.Fatal("Setup: the first scan's write left no reading")
	}
	for _, f := range []string{"live.crt", "live.key"} {
		if err := os.Remove(filepath.Join(in, f)); err != nil {
			t.Fatal(err)
		}
	}
	res := runScans(t, scanner, 1)
	if res.Removed != 1 || res.FileReach != nil {
		t.Errorf("after the source went: Removed %d, FileReach %+v; want 1 and nil", res.Removed, res.FileReach)
	}
}

// TestScannerRun_a_kept_orphan_keeps_being_read pins the reach pass: a file no
// source reaches any more, kept by the warn lifecycle, is still read each scan,
// and a scan whose walk listed the whole tree drops the reading of a file it no
// longer finds.
// Serial: it swaps slog.Default() and the write and check seams.
func TestScannerRun_a_kept_orphan_keeps_being_read(t *testing.T) {
	var written *filesafe.Reach
	durable := true
	stubWriteReach(t, &written, &durable)
	orphanReach := (*filesafe.Reach)(nil)
	prev := checkDataFile
	checkDataFile = func(f *os.File) (*filesafe.Reach, error) {
		if filepath.Base(f.Name()) == "live.pfx" {
			return orphanReach, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { checkDataFile = prev })
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	writeSelfSignedPair(t, in, "kept")
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	runScans(t, scanner, 1)
	for _, f := range []string{"live.crt", "live.key"} {
		if err := os.Remove(filepath.Join(in, f)); err != nil {
			t.Fatal(err)
		}
	}
	orphanReach = otherReach
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.First != "live.pfx" || res.FileReach.Files != 1 {
		t.Fatalf("after live's source went and live.pfx widened: FileReach %+v, want live.pfx's reading", res.FileReach)
	}
	if err := os.Remove(filepath.Join(out, "live.pfx")); err != nil {
		t.Fatal(err)
	}
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("after live.pfx was removed: FileReach %+v, want nil", res.FileReach)
	}
}

// TestStoreWrite_reports_a_write_that_is_not_durable pins the one log source for
// a folder flush failure: filesafe's own warning is discarded, so the store logs
// Result.Durable == false itself.
// Serial: it swaps slog.Default() and the write seam.
func TestStoreWrite_reports_a_write_that_is_not_durable(t *testing.T) {
	var written *filesafe.Reach
	durable := false
	stubWriteReach(t, &written, &durable)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	logs := captureLogs(t)
	runScans(t, newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror}), 1)
	if got := countRecords(logs, slog.LevelWarn, notDurableMsg, "path", "live.pfx"); got != 1 {
		t.Errorf("a write that is not durable logged %d WARNs naming it, want 1; log = %q", got, logs.Messages())
	}
}

// TestStoreWrite_options_create_no_folder pins why ErrModeNotStored cannot reach
// a write: filesafe returns it from a write only when a mkdir option asks it to
// create a folder, and the store creates its folders itself. The write's own
// options, replayed into a missing folder, must fail and create nothing. They
// also carry the quiet logger, so the store is the one log source for a write.
// Serial: it swaps the write seam.
func TestStoreWrite_options_create_no_folder(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	prev := writeFileInRoot
	replayed := false
	writeFileInRoot = func(ctx context.Context, root *os.Root, name string, data []byte, opts ...filesafe.WriteOption) (filesafe.Result, error) {
		if !replayed {
			replayed = true
			if !slices.Contains(opts, filesafe.WriteOption(mounts.Quiet())) {
				t.Error("the store wrote without the quiet logger option: filesafe would report the file's reach a second time")
			}
			if _, err := filesafe.WriteFileInRoot(ctx, root, "missing/"+name, data, opts...); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("a write with the store's options into a missing folder = %v, want fs.ErrNotExist", err)
			}
		}
		return prev(ctx, root, name, data, opts...)
	}
	t.Cleanup(func() { writeFileInRoot = prev })
	_ = captureLogs(t)
	runScans(t, newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror}), 1)
	if !replayed {
		t.Fatal("no write ran")
	}
	if _, err := os.Stat(filepath.Join(out, "missing")); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("the replay created the folder %q (stat %v)", "missing", err)
	}
}

// TestScannerRun_refuses_a_link_put_at_output_between_scans pins the per-scan
// /output open: a link swapped in at /output after a scan is refused, and
// nothing is written through it.
// Serial: it swaps slog.Default().
func TestScannerRun_refuses_a_link_put_at_output_between_scans(t *testing.T) {
	in := t.TempDir()
	writeSelfSignedPair(t, in, "live")
	base := t.TempDir()
	out, elsewhere := filepath.Join(base, "output"), t.TempDir()
	if err := os.Mkdir(out, 0o700); err != nil {
		t.Fatal(err)
	}
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	runScans(t, scanner, 1)
	if err := os.Rename(out, out+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, out); err != nil {
		t.Fatal(err)
	}
	res, err := scanner.Run(t.Context())
	if err == nil || res.Outcome != OutcomeAborted {
		t.Fatalf("Run(/output a link) = %v, outcome %v; want an aborted scan", err, res.Outcome)
	}
	entries, err := os.ReadDir(elsewhere)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Errorf("the scan wrote %d entries through the link, want none", len(entries))
	}
}

// TestScannerRun_a_stopped_claims_read_is_no_verdict pins the flat record's
// load under a stop: a read that fails once the stop landed logs nothing and
// leaves the record unloaded.
// Serial: it swaps slog.Default() and the read seam.
func TestScannerRun_a_stopped_claims_read_is_no_verdict(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	_ = captureLogs(t)
	runScans(t, newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutFlat}), 1)
	ctx, cancel := context.WithCancel(t.Context())
	prev := readBoundedFile
	readBoundedFile = func(rctx context.Context, f *os.File, maxBytes int64) ([]byte, error) {
		if filepath.Base(f.Name()) == claimsFile {
			cancel()
			return nil, errors.Join(rctx.Err(), context.Canceled)
		}
		return prev(rctx, f, maxBytes)
	}
	t.Cleanup(func() { readBoundedFile = prev })
	logs := captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutFlat})
	if _, err := scanner.Run(ctx); !IsShutdown(err) {
		t.Fatalf("Run = %v, want a shutdown", err)
	}
	if got := logs.CountLevel(slog.LevelWarn, claimsUnreadableMsg); got != 0 {
		t.Errorf("a stopped claims read logged %d %q WARNs, want none; log = %q", got, claimsUnreadableMsg, logs.Messages())
	}
	if scanner.claimsLoaded {
		t.Error("a stopped claims read marked the record loaded")
	}
}

// TestScannerRun_a_write_that_fails_during_a_stop_is_a_shutdown pins that the
// stop wins at the write: a write whose own fault overlapped the stop logs no
// conversion failure.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_a_write_that_fails_during_a_stop_is_a_shutdown(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	ctx, cancel := context.WithCancel(t.Context())
	prev := writeFileInRoot
	writeFileInRoot = func(context.Context, *os.Root, string, []byte, ...filesafe.WriteOption) (filesafe.Result, error) {
		cancel()
		return filesafe.Result{}, syscall.EIO
	}
	t.Cleanup(func() { writeFileInRoot = prev })
	logs := captureLogs(t)
	if _, err := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror}).Run(ctx); !IsShutdown(err) {
		t.Fatalf("Run = %v, want a shutdown", err)
	}
	if got := logs.CountLevel(slog.LevelError, conversionFailedMsg); got != 0 {
		t.Errorf("a write that failed during a stop logged %d %q ERRORs, want none; log = %q", got, conversionFailedMsg, logs.Messages())
	}
}

// TestFileReaches_instance pins the instance over the readings: the widest grant
// wins, the first file in path order among the widest names it, and the probe's
// prediction stands only while no file reads wider.
func TestFileReaches_instance(t *testing.T) {
	t.Parallel()
	unproven := &filesafe.Reach{Kind: filesafe.ReachUnproven}
	user := &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalNamedUser}
	r := &fileReaches{probe: user}
	if got := r.instance(); got == nil || got.Grant != grantACLUser || got.Files != 0 || got.First != "" {
		t.Errorf("a probe alone = %+v, want its grant with no file", got)
	}
	r.set("b.pfx", groupReach)
	r.set("c.pfx", otherReach)
	r.set("a.pfx", otherReach)
	if got := r.instance(); got == nil || got.Grant != grantOther || got.First != "a.pfx" || got.Files != 3 {
		t.Errorf("three readings = %+v, want grant other on a.pfx, 3 files", got)
	}
	r.set("z.pfx", unproven)
	if got := r.instance(); got.Grant != grantUnproven || got.First != "z.pfx" {
		t.Errorf("with an unproven reading = %+v, want grant unproven on z.pfx", got)
	}
	for _, rel := range []string{"a.pfx", "b.pfx", "c.pfx"} {
		r.drop(rel)
	}
	r.set("z.pfx", nil)
	if got := r.instance(); got == nil || got.Files != 0 {
		t.Errorf("every file owner-only = %+v, want the probe's prediction back", got)
	}
	r.set("g.pfx", groupReach)
	r.probe = otherReach
	if got := r.instance(); got.Grant != grantOther || got.First != "" || got.Files != 1 {
		t.Errorf("a wider probe over a group file = %+v, want the probe's grant other with 1 file", got)
	}
	r.drop("g.pfx")
	r.probe = nil
	if got := r.instance(); got != nil {
		t.Errorf("no reading and no probe = %+v, want nil", got)
	}
}

// TestGrantRank pins the order "widest" reads: a named user, then a group, then
// everyone, then unproven.
func TestGrantRank(t *testing.T) {
	t.Parallel()
	order := [][]string{{grantACLUser}, {grantGroup, grantACLGroup}, {grantOther, grantACLEveryone}, {grantUnproven}}
	for i, tier := range order {
		for _, g := range tier {
			if got := grantRank(g); got != i+1 {
				t.Errorf("grantRank(%s) = %d, want %d", g, got, i+1)
			}
		}
	}
}

// TestReportDanglingLink_logs_no_target_outside_input pins that the link's
// target, read again at the record, is logged only when it names a path inside
// /input: a link replaced since the walk judged it can name an absolute path.
// Serial: it swaps slog.Default().
func TestReportDanglingLink_logs_no_target_outside_input(t *testing.T) {
	in := t.TempDir()
	if err := os.Symlink("/elsewhere/live.crt", filepath.Join(in, "abs.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("gone/live.crt", filepath.Join(in, "rel.crt")); err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(in)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	sw := &scanWalk{
		src:      &source{root: root},
		standing: newStanding(),
		facts:    map[string]entryFacts{"abs.crt": {linked: true}, "rel.crt": {linked: true}},
	}
	logs := captureLogs(t)
	sw.reportDanglingLink("abs.crt")
	sw.reportDanglingLink("rel.crt")
	if countRecords(logs, slog.LevelWarn, danglingSourceMsg, "target", "/elsewhere/live.crt") != 0 {
		t.Errorf("an absolute target was logged; log = %q", logs.Messages())
	}
	if countRecords(logs, slog.LevelWarn, danglingSourceMsg, "target", "gone/live.crt") != 1 {
		t.Errorf("a target inside /input was not logged; log = %q", logs.Messages())
	}
}

// TestScannerRun_reads_the_ownership_records_reach_at_load pins the record's
// own reading: a flat scanner reads the record each scan, so a record left or
// made wider than owner-only is reported though no scan writes it again, and a
// record removed drops its reading.
// Serial: it swaps slog.Default() and the check seam.
func TestScannerRun_reads_the_ownership_records_reach_at_load(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	_ = captureLogs(t)
	opts := Options{Layout: outputpolicy.LayoutFlat}
	runScans(t, newVerdictScanner(in, out, opts), 1)
	recordReach := groupReach
	prev := checkDataFile
	checkDataFile = func(f *os.File) (*filesafe.Reach, error) {
		if filepath.Base(f.Name()) == claimsFile {
			return recordReach, nil
		}
		return nil, nil
	}
	t.Cleanup(func() { checkDataFile = prev })
	scanner := newVerdictScanner(in, out, opts)
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.First != claimsFile || res.FileReach.Grant != grantGroup {
		t.Fatalf("a restart over a group-readable record reports FileReach %+v, want the record's reading", res.FileReach)
	}
	recordReach = otherReach
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.Grant != grantOther {
		t.Errorf("after the record widened FileReach %+v, want grant other: the record is read each scan", res.FileReach)
	}
	if err := os.Remove(filepath.Join(out, claimsFile)); err != nil {
		t.Fatal(err)
	}
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("after the record was removed FileReach %+v, want nil", res.FileReach)
	}
}

// TestScannerRun_a_refused_write_during_a_stop_is_no_standing_condition pins the
// stop at the health-neutral write refusal: a refused rewrite of a prior that
// could not be read logs no unwritable-artifact WARN once the stop landed.
// Serial: it swaps slog.Default() and the read and write seams.
func TestScannerRun_a_refused_write_during_a_stop_is_no_standing_condition(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	_ = captureLogs(t)
	runScans(t, newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror}), 1)
	ctx, cancel := context.WithCancel(t.Context())
	prevRead := readBoundedFile
	readBoundedFile = func(context.Context, *os.File, int64) ([]byte, error) { return nil, syscall.EIO }
	t.Cleanup(func() { readBoundedFile = prevRead })
	prevWrite := writeFileInRoot
	writeFileInRoot = func(context.Context, *os.Root, string, []byte, ...filesafe.WriteOption) (filesafe.Result, error) {
		cancel()
		return filesafe.Result{}, &fs.PathError{Op: "openat", Path: "live.pfx", Err: syscall.EACCES}
	}
	t.Cleanup(func() { writeFileInRoot = prevWrite })
	logs := captureLogs(t)
	if _, err := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror}).Run(ctx); !IsShutdown(err) {
		t.Fatalf("Run = %v, want a shutdown", err)
	}
	if got := logs.CountLevel(slog.LevelWarn, unreplaceableArtifactMsg); got != 0 {
		t.Errorf("a refused write during a stop logged %d %q WARNs, want none; log = %q", got, unreplaceableArtifactMsg, logs.Messages())
	}
}

// TestScannerRun_a_failed_record_write_during_a_stop_is_no_standing_condition pins
// the record's write, which runs past a stop: its failure then logs no WARN.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_a_failed_record_write_during_a_stop_is_no_standing_condition(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	ctx, cancel := context.WithCancel(t.Context())
	writes := stubClaimsWrites(t, func() error {
		cancel()
		return syscall.EIO
	})
	logs := captureLogs(t)
	if _, err := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutFlat}).Run(ctx); !IsShutdown(err) {
		t.Fatalf("Run = %v, want a shutdown", err)
	}
	if *writes != 1 {
		t.Fatalf("the record was written %d times, want 1", *writes)
	}
	if got := logs.CountLevel(slog.LevelWarn, claimsUnwritableMsg); got != 0 {
		t.Errorf("a record write that failed during a stop logged %d %q WARNs, want none; log = %q", got, claimsUnwritableMsg, logs.Messages())
	}
}

// TestScannerRun_an_incomplete_reach_walk_keeps_the_probe pins that only a scan
// whose reach walk listed all of /output retires the start probe's prediction:
// an /output over the entry budget keeps it.
// Serial: it swaps slog.Default() and the write seam.
func TestScannerRun_an_incomplete_reach_walk_keeps_the_probe(t *testing.T) {
	var written *filesafe.Reach
	durable := true
	stubWriteReach(t, &written, &durable)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	for i := range 10 {
		if err := os.WriteFile(filepath.Join(out, "junk"+string(rune('a'+i))), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{ProbeReach: otherReach, MaxScanEntries: 6, Layout: outputpolicy.LayoutMirror})
	if res := runScans(t, scanner, 1); res.FileReach == nil || res.FileReach.Grant != grantOther || res.FileReach.Files != 0 {
		t.Fatalf("a first scan whose reach walk stopped at the budget = FileReach %+v, want the probe's prediction", res.FileReach)
	}
	for i := range 10 {
		if err := os.Remove(filepath.Join(out, "junk"+string(rune('a'+i)))); err != nil {
			t.Fatal(err)
		}
	}
	if res := runScans(t, scanner, 1); res.FileReach != nil {
		t.Errorf("a scan whose reach walk listed all of /output = FileReach %+v, want nil", res.FileReach)
	}
}

// TestScannerRun_a_stop_during_the_reach_walk_is_a_shutdown pins that a scan the
// stop ends during its reach walk is not reported complete.
// Serial: it swaps slog.Default() and the check seam.
func TestScannerRun_a_stop_during_the_reach_walk_is_a_shutdown(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	writeSelfSignedPair(t, in, "kept")
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	runScans(t, scanner, 1)
	for _, f := range []string{"live.crt", "live.key"} {
		if err := os.Remove(filepath.Join(in, f)); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	prev := checkDataFile
	checkDataFile = func(f *os.File) (*filesafe.Reach, error) {
		if filepath.Base(f.Name()) == "live.pfx" {
			cancel()
		}
		return nil, nil
	}
	t.Cleanup(func() { checkDataFile = prev })
	if res, err := scanner.Run(ctx); !IsShutdown(err) || res.Outcome == OutcomeComplete {
		t.Errorf("Run with a stop during the reach walk = %v, outcome %v; want a shutdown that is not complete", err, res.Outcome)
	}
}
