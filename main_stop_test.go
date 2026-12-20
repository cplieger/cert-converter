package main

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"testing/synctest"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/watch"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/slogx/capture"
)

// useStopTestVolumes points the volume seam at a fresh /input and the given
// /output, and the health marker at a fresh folder, for one test.
func useStopTestVolumes(t *testing.T, output string) {
	t.Helper()
	prevVolumes, prevMarker := requiredVolumes, healthMarkerPath
	requiredVolumes = mounts.Paths{Input: t.TempDir(), Output: output}
	healthMarkerPath = filepath.Join(t.TempDir(), "cert-converter.healthy")
	t.Cleanup(func() { requiredVolumes, healthMarkerPath = prevVolumes, prevMarker })
}

// countScans swaps the watch callback for one that counts the scans the
// watcher starts, for one test.
func countScans(t *testing.T) *atomic.Int32 {
	t.Helper()
	var scans atomic.Int32
	prev := watchCallback
	watchCallback = func(*process.Scanner, *obs.Reporter, *health.Status, *readiness) func(context.Context, bool) {
		return func(context.Context, bool) { scans.Add(1) }
	}
	t.Cleanup(func() { watchCallback = prev })
	return &scans
}

// assertShutdownOnly fails unless the exit was one shutdown: code 0, one INFO
// `shutting down` record and no ERROR record, since a refusal record fires
// CertConverterStartupRefused and the dead-detection record fires
// CertConverterChangeDetectionDead.
func assertShutdownOnly(t *testing.T, logs *capture.Recorder, code int) {
	t.Helper()
	if code != 0 {
		t.Errorf("exit code %d, want 0: a stop is a shutdown (logs %v)", code, logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelInfo, "shutting down"); n != 1 {
		t.Errorf("logged %d INFO %q records, want 1 (logs %v)", n, "shutting down", logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelError, ""); n != 0 {
		t.Errorf("logged %d ERROR records after a stop, want none (logs %v)", n, logs.Messages())
	}
}

// TestRunWatcher_aStopDuringStartUpIsAShutdown pins the stop rule at each start-up
// check: with the stop already in, a configuration the app refuses, a missing
// /output and checks that all pass each end as one shutdown, with no refusal
// record and no scan. An ALLOWED_HOSTS entry no Host can match makes the ops
// setup warn, so a start that went past the volume check shows.
// Serial (no t.Parallel): it uses t.Setenv and swaps slog.Default(),
// requiredVolumes, healthMarkerPath and watchCallback.
func TestRunWatcher_aStopDuringStartUpIsAShutdown(t *testing.T) {
	for _, tc := range []struct {
		name string
		// password is PFX_PASSWORD; empty leaves it unset, which the configuration refuses.
		password string
		output   func(t *testing.T) string
	}{
		{"a refused configuration", "", func(t *testing.T) string { return t.TempDir() }},
		{"a missing output volume", "test-password", func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent") }},
		{"checks that all pass", "test-password", func(t *testing.T) string { return t.TempDir() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LOG_LEVEL", "info")
			t.Setenv("METRICS_LISTEN_ADDR", "127.0.0.1:0")
			t.Setenv("ALLOWED_HOSTS", "http://cert-converter")
			if tc.password != "" {
				t.Setenv("PFX_PASSWORD", tc.password)
			}
			useStopTestVolumes(t, tc.output(t))
			scans := countScans(t)
			logs := capture.Default(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			assertShutdownOnly(t, logs, runWatcher(ctx))
			if n := scans.Load(); n != 0 {
				t.Errorf("the watcher started %d scans after the stop, want none", n)
			}
			if n := logs.Count("ALLOWED_HOSTS contains entries"); n != 0 {
				t.Errorf("the start reached the ops setup after the stop (%d host warnings), want it ended at the volume check (logs %v)", n, logs.Messages())
			}
		})
	}
}

// TestRunWatcher_aStopDuringTheBindIsAShutdown stops runWatcher while httpserver
// retries a busy METRICS_LISTEN_ADDR (every 250 ms for 5 s). In a synctest bubble
// runWatcher waits in that retry with the clock still; after the stop, the done
// check does not block, so the fake clock never runs the retry out and only a bind
// that ends on the stop passes. A refusal decided before the stop fails it too.
// Serial (no t.Parallel): it uses t.Setenv and swaps slog.Default(),
// requiredVolumes and healthMarkerPath.
func TestRunWatcher_aStopDuringTheBindIsAShutdown(t *testing.T) {
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = busy.Close() })
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("PFX_PASSWORD", "test-password")
	t.Setenv("METRICS_LISTEN_ADDR", busy.Addr().String())
	t.Setenv("ALLOWED_HOSTS", "")
	useStopTestVolumes(t, t.TempDir())
	logs := capture.Default(t)

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		done := make(chan int, 1)
		go func() { done <- runWatcher(ctx) }()

		synctest.Wait()
		select {
		case code := <-done:
			t.Fatalf("runWatcher returned %d before the stop, want it waiting in the busy-port retry (logs %v)", code, logs.Messages())
		default:
		}
		cancel()
		synctest.Wait()
		select {
		case code := <-done:
			assertShutdownOnly(t, logs, code)
		default:
			t.Fatal("runWatcher kept binding after the stop: the busy-port retry did not end on it")
		}
	})
}

// TestReportWatchExit_aLossAfterTheStopIsAShutdown pins the stop rule at the
// watcher's exit: a change-detection loss the watcher reports once the stop has
// landed ends as the shutdown record, not as the dead-detection ERROR.
// Serial (no t.Parallel): it swaps slog.Default().
func TestReportWatchExit_aLossAfterTheStopIsAShutdown(t *testing.T) {
	logs := capture.Default(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	assertShutdownOnly(t, logs, reportWatchExit(ctx, &watch.LostError{Cause: "the fsnotify events channel closed"}))
}

// TestScanAndSetHealth_aFailureAfterTheStopIsAShutdown pins the stop rule at the
// scan: a scan that fails for a reason of its own once the stop has landed (here an
// /input root that is gone) logs the shutdown INFO, not `processing failed` at
// ERROR, and leaves the health verdict as it was.
// Serial (no t.Parallel): it swaps slog.Default().
func TestScanAndSetHealth_aFailureAfterTheStopIsAShutdown(t *testing.T) {
	marker, markerPath := newTestMarker(t)
	marker.Set(true)
	scanner := newTestScanner(filepath.Join(t.TempDir(), "gone"), t.TempDir(), "", convert.EncNameModern2023)
	logs := capture.Default(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if scanAndSetHealth(ctx, scanner, testReporter(), marker, false) {
		t.Error("scanAndSetHealth after the stop = true, want false: the scan did not finish")
	}
	if n := logs.CountLevel(slog.LevelError, ""); n != 0 {
		t.Errorf("logged %d ERROR records for a scan that failed after the stop, want none (logs %v)", n, logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelInfo, "scan interrupted by shutdown"); n != 1 {
		t.Errorf("logged %d INFO shutdown records for the scan, want 1 (logs %v)", n, logs.Messages())
	}
	if n := logs.Count("scan complete"); n != 0 {
		t.Errorf("reported the scan the stop cut short (%d scan complete records), want no report (logs %v)", n, logs.Messages())
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Errorf("the health marker changed after a scan the stop cut short: %v", err)
	}
}
