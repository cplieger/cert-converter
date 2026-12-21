package process

import (
	"log/slog"
	"os"
	"path/filepath"
	"testing"

	"github.com/cplieger/go/filesafe"
)

// stubFolderReach makes every scan read *reach as /output's reach.
func stubFolderReach(t *testing.T, reach **filesafe.Reach) {
	t.Helper()
	prev := folderReach
	folderReach = func(*os.Root) *filesafe.Reach { return *reach }
	t.Cleanup(func() { folderReach = prev })
}

// TestScannerRun_reports_the_output_reach_as_a_standing_condition pins the
// data_reach_wide lifecycle on /output: each scan carries its own reading, the
// WARN is logged when the reach begins and when it changes, DEBUG while it holds,
// and one clear record once only the owner can reach the folder.
// Serial: it swaps slog.Default() and the folderReach seam.
func TestScannerRun_reports_the_output_reach_as_a_standing_condition(t *testing.T) {
	group := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalGroupBits}
	wider := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits}
	reach := group
	stubFolderReach(t, &reach)
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	logs := captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{})

	if res := runScans(t, scanner, 2); res.OutputReach != group {
		t.Errorf("OutputReach = %v, want the scan's own reading %v", res.OutputReach, group)
	}
	if w, d := logs.CountLevel(slog.LevelWarn, outputReachMsg), logs.CountLevel(slog.LevelDebug, outputReachMsg); w != 1 || d != 1 {
		t.Errorf("two scans over one reach logged %d WARNs and %d DEBUGs, want 1 and 1; log = %q", w, d, logs.Messages())
	}
	if got := countRecords(logs, slog.LevelWarn, outputReachMsg, "reach", group.String()); got != 1 ||
		!logs.HasAttr(outputReachMsg, "condition", condDataReachWide) || !logs.HasAttr(outputReachMsg, "dir", out) {
		t.Errorf("the WARN does not carry condition %s, dir %s and reach %q; log = %q", condDataReachWide, out, group, logs.Messages())
	}

	reach = wider
	if res := runScans(t, scanner, 1); res.OutputReach != wider {
		t.Errorf("after a change OutputReach = %v, want %v", res.OutputReach, wider)
	}
	if got := countRecords(logs, slog.LevelWarn, outputReachMsg, "reach", wider.String()); got != 1 {
		t.Errorf("a changed reach logged %d WARNs naming it, want 1; log = %q", got, logs.Messages())
	}

	reach = nil
	if res := runScans(t, scanner, 1); res.OutputReach != nil {
		t.Errorf("an owner-only folder reports OutputReach %v, want nil", res.OutputReach)
	}
	if !logs.HasAttr(standingClearedMsg, "condition", condDataReachWide) {
		t.Errorf("an owner-only reading logged no clear record; log = %q", logs.Messages())
	}
	if got := logs.CountLevel(slog.LevelWarn, outputReachMsg); got != 2 {
		t.Errorf("the owner-only folder was still reported: %d WARNs in total, want 2", got)
	}
}

// TestScannerRun_an_aborted_scan_carries_the_output_reach pins the carry: New logs
// the start check's reading (Options.OutputReach) at once, a scan that could not
// open /output reports the last reading and logs nothing about it, and a scan
// that opened /output reads it even when /input will not open.
// Serial: it swaps slog.Default() and the folderReach seam.
func TestScannerRun_an_aborted_scan_carries_the_output_reach(t *testing.T) {
	seeded := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalOwningGroup}
	read := &filesafe.Reach{Kind: filesafe.ReachUnproven}
	reach := read
	stubFolderReach(t, &reach)
	in := t.TempDir()
	writeSelfSignedPair(t, in, "live")
	missing := filepath.Join(t.TempDir(), "output")
	logs := captureLogs(t)

	scanner := newVerdictScanner(in, missing, Options{OutputReach: seeded})
	if got := countRecords(logs, slog.LevelWarn, outputReachMsg, "reach", seeded.String()); got != 1 {
		t.Errorf("New with a wide start reading logged %d WARNs naming it, want 1: the warning must not wait for a scan; log = %q", got, logs.Messages())
	}
	res, err := scanner.Run(t.Context())
	if err == nil || res.Outcome != OutcomeAborted || res.OutputReach != seeded {
		t.Fatalf("Run(output missing) = %v, outcome %v, OutputReach %v; want an aborted scan carrying the start reading %v", err, res.Outcome, res.OutputReach, seeded)
	}
	if got := logs.CountLevel(slog.LevelWarn, outputReachMsg); got != 1 {
		t.Errorf("an aborted scan logged reach WARNs (%d in total), want only the start's: it read no reach", got)
	}

	if err := os.Mkdir(missing, 0o700); err != nil {
		t.Fatal(err)
	}
	if res := runScans(t, scanner, 1); res.OutputReach != read {
		t.Fatalf("OutputReach = %v, want the scan's own reading %v", res.OutputReach, read)
	}
	if err := os.Rename(missing, missing+".away"); err != nil {
		t.Fatal(err)
	}
	if res, _ := scanner.Run(t.Context()); res.Outcome != OutcomeAborted || res.OutputReach != read {
		t.Errorf("a later aborted scan reports outcome %v, OutputReach %v; want aborted carrying %v", res.Outcome, res.OutputReach, read)
	}

	// /output opens while /input does not: the scan still reads /output's reach.
	if err := os.Rename(missing+".away", missing); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(in, in+".away"); err != nil {
		t.Fatal(err)
	}
	reach = seeded
	if res, _ := scanner.Run(t.Context()); res.Outcome != OutcomeAborted || res.OutputReach != seeded {
		t.Errorf("a scan with /input missing reports outcome %v, OutputReach %v; want aborted with the new reading %v", res.Outcome, res.OutputReach, seeded)
	}
}

// TestScannerRun_leaves_the_output_roots_mode_to_its_reach pins the one judgement
// of the /output root: a permissive root draws no permissive_output_dir WARN,
// since its reach reports who else can reach it.
// Serial: it swaps slog.Default().
func TestScannerRun_leaves_the_output_roots_mode_to_its_reach(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	chmodOrSkip(t, out, 0o777)
	logs := captureLogs(t)
	runScans(t, newVerdictScanner(in, out, Options{}), 1)
	if got := logs.CountLevel(slog.LevelWarn, permissiveDirLine) + logs.CountLevel(slog.LevelDebug, permissiveDirLine); got != 0 {
		t.Errorf("a permissive /output root logged %d permissive_output_dir records, want none; log = %q", got, logs.Messages())
	}
	if got := logs.CountLevel(slog.LevelWarn, outputReachMsg); got != 1 {
		t.Errorf("a 0777 /output root logged %d reach WARNs, want 1; log = %q", got, logs.Messages())
	}
}
