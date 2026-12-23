package mounts

import (
	"context"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/cplieger/go/slogx/capture"
)

// TestVerify_refuses_a_fifo_at_a_required_mount_path pins the ordering openMount
// cannot state in code: os.Stat decides the type BEFORE os.OpenRoot, because
// open(2) on a FIFO with no writer blocks and os.OpenRoot opens the name before
// it fstats it, so a fold of the type check into the open's error would park the
// start there. Bounded by a deadline rather than a duration, it fails closed with
// a message. Serial (no t.Parallel): it swaps the process-global slog default.
func TestVerify_refuses_a_fifo_at_a_required_mount_path(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "input")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo unsupported on this platform: %v", err)
	}
	_ = capture.Default(t)

	output := t.TempDir()
	done := make(chan bool, 1)
	go func() {
		_, refusals := Verify(context.Background(), Paths{Input: fifo, Output: output}, 0o600)
		done <- len(refusals) == 0
	}()
	select {
	case ready := <-done:
		if ready {
			t.Error("Verify accepted a FIFO at a required mount path")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Verify blocked in open(2) on a FIFO at a required mount path: the type check no longer precedes the open")
	}
}
