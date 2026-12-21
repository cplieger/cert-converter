package main

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/slogx/capture"
)

// TestRunWatcher_hands_the_start_reach_to_the_scanner pins runWatcher's wiring of
// the start check's /output reach into the scanner: a first scan that cannot open
// /output reports that reading, not an owner-only folder.
// Serial (no t.Parallel): it uses t.Setenv and swaps slog.Default(),
// requiredVolumes, healthMarkerPath and watchCallback.
func TestRunWatcher_hands_the_start_reach_to_the_scanner(t *testing.T) {
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("PFX_PASSWORD", "test-password")
	output := t.TempDir()
	if err := os.Chmod(output, 0o755); err != nil {
		t.Fatal(err)
	}
	useStopTestVolumes(t, output)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan process.ScanResult, 1)
	prev := watchCallback
	watchCallback = func(s *process.Scanner, _ *obs.Reporter, _ *health.Status, _ *readiness) func(context.Context, bool) {
		return func(ctx context.Context, _ bool) {
			if err := os.Rename(output, output+".away"); err != nil {
				t.Error(err)
			}
			res, _ := s.Run(ctx)
			select {
			case first <- res:
			default:
			}
			cancel()
		}
	}
	t.Cleanup(func() { watchCallback = prev })
	logs := capture.Default(t)

	if code := runWatcher(ctx); code != 0 {
		t.Errorf("runWatcher = %d, want 0 after the stop (logs %v)", code, logs.Messages())
	}
	if got := logs.CountLevel(slog.LevelWarn, "the /output folder is not shown owner-only"); got != 1 {
		t.Errorf("a start with a 0755 /output whose first scan aborted logged %d reach WARNs, want 1 (logs %v)", got, logs.Messages())
	}
	select {
	case res := <-first:
		if res.Outcome != process.OutcomeAborted || res.OutputReach == nil {
			t.Errorf("the first scan with /output gone = outcome %v, OutputReach %v; want an aborted scan carrying the start check's reading of a 0755 /output",
				res.Outcome, res.OutputReach)
		}
	default:
		t.Fatalf("the watcher ran no scan (logs %v)", logs.Messages())
	}
}
