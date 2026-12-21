package process

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// stubCheckDataFile runs during for each file the reach walk reads, named by its
// base name, and reads every file as no reach.
func stubCheckDataFile(t *testing.T, during func(base string)) {
	t.Helper()
	prev := checkDataFile
	checkDataFile = func(f *os.File) (*filesafe.Reach, error) {
		during(filepath.Base(f.Name()))
		return nil, nil
	}
	t.Cleanup(func() { checkDataFile = prev })
}

// TestScannerRun_a_budget_stopped_scan_a_stop_ends_publishes_nothing pins that the
// stop decides before the entry budget's answer: a scan that stopped at
// MAX_SCAN_ENTRIES and is then stopped during its reach walk returns no report and
// the stop, and publishes nothing. Answering the budget first published the
// prefix of a scan the stop had ended as the last scan.
// Serial: it swaps slog.Default() and the check seam.
func TestScannerRun_a_budget_stopped_scan_a_stop_ends_publishes_nothing(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	for _, stem := range []string{"a", "b", "c"} {
		writeSelfSignedPair(t, in, stem)
	}
	_ = captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{Layout: outputpolicy.LayoutMirror})
	runScans(t, scanner, 1)
	// Four entries: the input walk stops at b.key, having read a's and b's pfx,
	// while the output walk lists its four; c.pfx is a kept output only the reach
	// walk reads, and the stop lands there.
	scanner.opts.MaxScanEntries = 4
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	stubCheckDataFile(t, func(base string) {
		if base == "c.pfx" {
			cancel()
		}
	})
	logs := captureLogs(t)
	requireStopped(t, logs, scanner)(scanner.Run(ctx))

	// The control: the same scan with no stop is a budget stop, reported with no
	// error.
	stubCheckDataFile(t, func(string) {})
	res, err := scanner.Run(t.Context())
	if err != nil || res == nil || res.Outcome != OutcomeBudgetStopped {
		t.Fatalf("Run(over budget, no stop) = (%+v, %v), want a budget-stopped report and no error", res, err)
	}
}

// TestScannerRun_a_stop_during_the_verdict_keeps_the_last_published_conditions pins
// that Run decides after the whole report is prepared, and that a stopped scan
// changes no standing condition: a stop landing while the verdict merges the
// sources, after the scan proved a condition gone, leaves the condition standing,
// so the next scan logs its clear.
// Serial: it swaps slog.Default() and the conversion clock.
func TestScannerRun_a_stop_during_the_verdict_keeps_the_last_published_conditions(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "live")
	blocker := filepath.Join(in, "blocked.crt")
	if err := os.Mkdir(blocker, 0o750); err != nil {
		t.Fatal(err)
	}
	logs := captureLogs(t)
	scanner := newVerdictScanner(in, out, Options{})
	runScans(t, scanner, 1)
	if n := logs.Count(unreadablePathsMsg); n != 1 {
		t.Fatalf("setup: the first scan logged %d unreadable_paths onsets, want 1: %q", n, logs.Messages())
	}
	if err := os.Remove(blocker); err != nil {
		t.Fatal(err)
	}
	// A new pair converts, so the verdict reads the conversion clock.
	writeSelfSignedPair(t, in, "new")
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	prev := conversionClock
	conversionClock = func() time.Time {
		cancel()
		return prev()
	}
	t.Cleanup(func() { conversionClock = prev })
	logs = captureLogs(t)
	requireStopped(t, logs, scanner)(scanner.Run(ctx))

	conversionClock = prev
	runScans(t, scanner, 1)
	if got := logs.AttrValuesExact(standingClearedMsg, attrCondition); !slices.Contains(got, condUnreadablePaths) {
		t.Errorf("the scan after the stopped one cleared %q, want %s cleared there: the stopped scan's clear was published", got, condUnreadablePaths)
	}
}

// TestScannerRun_a_stopped_or_failed_scan_logs_only_the_removals_it_completed pins
// what a scan that publishes nothing still logs: the audits of the stale temp and
// the orphan it removed, once each, at their levels, and no other record. The
// removals stay done and the published sweep verdict stays. A panic after them
// does the same and propagates.
// Serial: it swaps slog.Default(), the reap wait and the check seam.
func TestScannerRun_a_stopped_or_failed_scan_logs_only_the_removals_it_completed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		panic bool
	}{
		{name: "a stop after the removal"},
		{name: "a panic after the removal", panic: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, out := t.TempDir(), t.TempDir()
			writeSelfSignedPair(t, in, "live")
			orphan := filepath.Join(out, "gone.pfx")
			temp := filepath.Join(out, ".atomicfile-333333.tmp")
			// A PEM file is no cleanup candidate under the default formats, so only
			// the reach walk, after the reaper, reads it.
			for _, f := range []string{orphan, temp, filepath.Join(out, "stray.crt")} {
				if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			aged := time.Now().Add(-2 * staleTempAge)
			if err := os.Chtimes(temp, aged, aged); err != nil {
				t.Fatal(err)
			}
			scanner := newVerdictScanner(in, out, Options{Lifecycle: outputpolicy.LifecycleSync})
			// The last published sweep verdict is degraded; this scan's clean sweep
			// would clear it.
			scanner.cleanupDegraded = true
			stubReapWait(t, func(context.Context) error { return nil })
			ctx, cancel := context.WithCancel(t.Context())
			t.Cleanup(cancel)
			stubCheckDataFile(t, func(base string) {
				if base != "stray.crt" {
					return
				}
				if tc.panic {
					panic("injected")
				}
				cancel()
			})
			logs := captureLogs(t)
			before := scanner.saveReport()
			recovered := func() (r any) {
				defer func() { r = recover() }()
				res, err := scanner.Run(ctx)
				if res != nil || err == nil {
					t.Errorf("Run = (%+v, %v), want no report and the stop", res, err)
				}
				return nil
			}()
			if tc.panic != (recovered != nil) {
				t.Fatalf("recovered %v, want a panic only when one was injected", recovered)
			}
			if got, want := logs.Messages(), []string{"reaped stale temp files", reapAuditMsg}; !slices.Equal(got, want) {
				t.Errorf("logged %q, want only %q", got, want)
			}
			if logs.CountLevel(slog.LevelWarn, reapAuditMsg) != 1 || logs.CountLevel(slog.LevelInfo, "reaped stale temp files") != 1 {
				t.Errorf("logged the audits at the wrong levels: %q", logs.Messages())
			}
			for _, f := range []string{orphan, temp} {
				if _, err := os.Stat(f); !os.IsNotExist(err) {
					t.Errorf("os.Stat(%s) = %v, want it removed: the removal stays done", filepath.Base(f), err)
				}
			}
			if !scanner.cleanupDegraded {
				t.Error("the scan that published nothing cleared the published sweep verdict")
			}
			requireReportUnchanged(t, scanner, &before)
		})
	}
}

// cancelOnHandle cancels the scan's context when the process handler takes its
// first record, during Run's replay of an admitted scan.
type cancelOnHandle struct {
	slog.Handler
	cancel context.CancelFunc
}

func (h cancelOnHandle) Handle(ctx context.Context, r slog.Record) error {
	h.cancel()
	return h.Handler.Handle(ctx, r)
}

// TestScannerRun_a_stop_during_the_replay_publishes_the_whole_report pins Run's
// decision as the commit point: a stop that lands while an admitted scan's
// records are logged changes nothing, and the scan is published whole.
// Serial: it swaps slog.Default().
func TestScannerRun_a_stop_during_the_replay_publishes_the_whole_report(t *testing.T) {
	in, out := t.TempDir(), t.TempDir()
	writeSelfSignedPair(t, in, "a")
	writeSelfSignedPair(t, in, "b")
	logger, logs := capture.New()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	capture.SwapDefault(t, slog.New(cancelOnHandle{Handler: logger.Handler(), cancel: cancel}))

	res, err := newVerdictScanner(in, out, Options{}).Run(ctx)
	if err != nil || res == nil || res.Converted != 2 {
		t.Fatalf("Run = (%+v, %v), want the admitted report with 2 converted", res, err)
	}
	if n := logs.Count("wrote pfx"); n != 2 {
		t.Errorf("logged %d of the 2 writes, want both: %q", n, logs.Messages())
	}
}
