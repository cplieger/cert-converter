package main

import (
	"context"
	"log/slog"
	"os"
	"testing"

	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/slogx/capture"
)

// groupReadableProbe is mounts.Verify with the probe file read group-readable,
// the reach no test filesystem gives a file written owner-only.
func groupReadableProbe(ctx context.Context, dirs mounts.Paths) (*filesafe.Reach, []mounts.Refusal) {
	_, refusals := mounts.Verify(ctx, dirs)
	if len(refusals) > 0 {
		return nil, refusals
	}
	return &filesafe.Reach{Kind: filesafe.ReachFile, Principals: filesafe.PrincipalGroupBits}, nil
}

// TestRunWatcher_hands_the_start_reach_to_the_scanner pins runWatcher's wiring of
// the start probe's reach into the scanner: a first scan that cannot open
// /output reports that prediction, not an owner-only file.
// Serial (no t.Parallel): it uses t.Setenv and swaps slog.Default(),
// requiredVolumes, healthMarkerPath, verifyVolumes and watchCallback.
func TestRunWatcher_hands_the_start_reach_to_the_scanner(t *testing.T) {
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("PFX_PASSWORD", "test-password")
	output := t.TempDir()
	useStopTestVolumes(t, output)
	prevVerify := verifyVolumes
	verifyVolumes = groupReadableProbe
	t.Cleanup(func() { verifyVolumes = prevVerify })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := make(chan *process.ScanResult, 1)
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
	if got := logs.CountLevel(slog.LevelWarn, "a file cert-converter wrote in /output is not shown owner-only"); got != 1 {
		t.Errorf("a start with a group-readable probe whose first scan aborted logged %d reach WARNs, want 1 (logs %v)", got, logs.Messages())
	}
	select {
	case res := <-first:
		if res.Outcome != process.OutcomeAborted || res.FileReach == nil || res.FileReach.Grant != "group" {
			t.Errorf("the first scan with /output gone = outcome %v, FileReach %+v; want an aborted scan carrying the start probe's group reading",
				res.Outcome, res.FileReach)
		}
	default:
		t.Fatalf("the watcher ran no scan (logs %v)", logs.Messages())
	}
}
