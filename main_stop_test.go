package main

import (
	"context"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"testing/synctest"

	"github.com/cplieger/cert-converter/internal/mounts"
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

// assertShutdownOnly fails unless runWatcher ended as one shutdown: exit 0, one
// INFO `shutting down` record and no ERROR record, since a refusal record fires
// CertConverterStartupRefused.
func assertShutdownOnly(t *testing.T, logs *capture.Recorder, code int) {
	t.Helper()
	if code != 0 {
		t.Errorf("runWatcher = %d, want 0: a stop during start-up is a shutdown (logs %v)", code, logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelInfo, "shutting down"); n != 1 {
		t.Errorf("runWatcher logged %d INFO %q records, want 1 (logs %v)", n, "shutting down", logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelError, ""); n != 0 {
		t.Errorf("runWatcher logged %d ERROR records after a stop, want none (logs %v)", n, logs.Messages())
	}
}

// TestRunWatcher_aStopDuringStartUpIsAShutdown pins the stop rule at each start-up
// step that can refuse: with the stop already in, a configuration the app refuses,
// a missing /output and a start whose steps all pass each end as one shutdown,
// with no refusal record and no first scan.
// Serial (no t.Parallel): it uses t.Setenv and swaps slog.Default(),
// requiredVolumes and healthMarkerPath.
func TestRunWatcher_aStopDuringStartUpIsAShutdown(t *testing.T) {
	for _, tc := range []struct {
		name string
		// password is PFX_PASSWORD; empty leaves it unset, which the configuration refuses.
		password string
		output   func(t *testing.T) string
	}{
		{"a refused configuration", "", func(t *testing.T) string { return t.TempDir() }},
		{"a missing output volume", "test-password", func(t *testing.T) string { return filepath.Join(t.TempDir(), "absent") }},
		{"every step passes", "test-password", func(t *testing.T) string { return t.TempDir() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("LOG_LEVEL", "info")
			t.Setenv("METRICS_LISTEN_ADDR", "")
			if tc.password != "" {
				t.Setenv("PFX_PASSWORD", tc.password)
			}
			useStopTestVolumes(t, tc.output(t))
			logs := capture.Default(t)
			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			assertShutdownOnly(t, logs, runWatcher(ctx))
			if n := logs.Count("fsnotify") + logs.Count("scan"); n != 0 {
				t.Errorf("the watcher ran after the stop (%d watch or scan records), want no first scan (logs %v)", n, logs.Messages())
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
