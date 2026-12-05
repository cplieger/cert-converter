package watch

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/go/slogx/capture"
)

const secretBase = "sentinel-pfx-pass"

// secretWatch runs watchLoop over a fresh root holding the secret file
// credentials/sentinel-pfx-pass, registered through WithSecretFiles.
type secretWatch struct {
	logs   *capture.Recorder
	secret string
	scans  *atomic.Int32
	cancel context.CancelFunc
	done   chan error
}

func startSecretWatch(t *testing.T) *secretWatch {
	t.Helper()
	logs := capture.Default(t)
	watcher := newTestWatcher(t)
	root := t.TempDir()
	secret := filepath.Join(root, "credentials", secretBase)
	if err := os.MkdirAll(filepath.Dir(secret), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("first\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	scans := new(atomic.Int32)
	w := New(root, func(context.Context, bool) { scans.Add(1) }, WithDebounce(20*time.Millisecond),
		WithSecretFiles(layout.NewSecretFiles([]string{filepath.Join("credentials", secretBase)})))
	if err := w.addWatchDirs(t.Context(), watcher, root); err != nil {
		t.Fatalf("setup: addWatchDirs = %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	sw := &secretWatch{logs: logs, secret: secret, scans: scans, cancel: cancel, done: make(chan error, 1)}
	go func() { sw.done <- w.watchLoop(ctx, watcher) }()
	return sw
}

// wait polls cond for up to ten seconds, leaving the loop running.
func (sw *secretWatch) wait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			sw.cancel()
			t.Fatalf("%s; messages %v", what, sw.logs.Messages())
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// stop cancels the loop and requires it to return nil.
func (sw *secretWatch) stop(t *testing.T) {
	t.Helper()
	sw.cancel()
	if err := <-sw.done; err != nil {
		t.Fatalf("watchLoop = %v, want nil", err)
	}
}

// TestWatchLoop_rotated_secret_file_under_the_root_names_no_path covers a
// password file mounted inside the watched tree: rewriting it with DEBUG on
// emits the one value-free skip record, starts no scan and names the file
// nowhere.
// Not parallel: it swaps the process-global slog default.
func TestWatchLoop_rotated_secret_file_under_the_root_names_no_path(t *testing.T) {
	sw := startSecretWatch(t)
	skipped := sw.logs.CountExact(layout.SecretSkipMsg)

	if err := os.WriteFile(sw.secret, []byte("rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sw.wait(t, "no secret-skip record after the rotation", func() bool {
		return sw.logs.CountExact(layout.SecretSkipMsg) > skipped
	})
	// Let ten debounce intervals pass, so a scan the event wrongly scheduled
	// would have run.
	time.Sleep(10 * 20 * time.Millisecond)
	sw.stop(t)
	if n := sw.scans.Load(); n != 0 {
		t.Errorf("scans after the secret's rotation = %d, want 0", n)
	}

	for _, r := range sw.logs.Records() {
		r.Attrs(func(a slog.Attr) bool {
			if v := a.Value.String(); strings.Contains(v, secretBase) {
				t.Errorf("record %q attr %s = %q names the secret file", r.Message, a.Key, v)
			}
			return true
		})
		if strings.Contains(r.Message, secretBase) {
			t.Errorf("record message %q names the secret file", r.Message)
		}
	}
}

// TestWatchLoop_temp_file_beside_a_secret_is_ordinary_input pins the
// documented boundary: only the configured path is skipped, so a rotation
// tool's temporary file is watched like any other file, its events logged at
// DEBUG under its own name, and its rename over the secret can start a scan.
// Not parallel: it swaps the process-global slog default.
func TestWatchLoop_temp_file_beside_a_secret_is_ordinary_input(t *testing.T) {
	sw := startSecretWatch(t)
	tmp := sw.secret + ".tmp"

	if err := os.WriteFile(tmp, []byte("rotated\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, sw.secret); err != nil {
		t.Fatal(err)
	}
	namesTmp := func() bool {
		for _, r := range sw.logs.Records() {
			found := false
			r.Attrs(func(a slog.Attr) bool {
				found = r.Message == "fs event" && a.Key == "path" && a.Value.String() == tmp
				return !found
			})
			if found {
				return true
			}
		}
		return false
	}
	sw.wait(t, "no fs event record names the temporary file, or no scan ran", func() bool {
		return namesTmp() && sw.scans.Load() > 0
	})
	sw.stop(t)
}
