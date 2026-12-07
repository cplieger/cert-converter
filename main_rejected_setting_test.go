package main

import (
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/go/slogx/capture"
)

const canary = "pasted-credential-canary"

// Serial (no t.Parallel): it swaps the process-global os.Stderr and runProbe.
func TestDispatchArgs_names_a_rejected_argument_by_position_never_its_text(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{args: []string{"cert-watcher", canary}, want: "argument 1"},
		{args: []string{"cert-watcher", canary, "now"}, want: "argument 1"},
		{args: []string{"cert-watcher", healthSubcommand, canary}, want: "position 2"},
		{args: []string{"cert-watcher", watchSubcommand, "x", canary}, want: "positions 2, 3"},
	} {
		t.Run(strings.Join(tc.args[1:], " "), func(t *testing.T) {
			prev := runProbe
			runProbe = func(string, time.Duration) { t.Error("a usage error must never probe the health marker") }
			t.Cleanup(func() { runProbe = prev })

			var code int
			out := captureStderr(t, func() { code = dispatchArgs(tc.args) })

			if code != exitUsage {
				t.Errorf("dispatchArgs(%d args) = %d, want %d", len(tc.args), code, exitUsage)
			}
			if strings.Contains(out, canary) {
				t.Errorf("stderr quotes the rejected argument: %q", out)
			}
			if !strings.Contains(out, tc.want) {
				t.Errorf("stderr = %q, want it to name the rejected %s", out, tc.want)
			}
		})
	}
}

// runToOpsRefusal runs the watcher path with the ops settings given and returns
// its exit code and stderr, where run's own logger writes; the refusal must
// stop it.
func runToOpsRefusal(t *testing.T, addr, hosts string) (code int, out string) {
	t.Helper()
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("PFX_PASSWORD", "test-password")
	t.Setenv("METRICS_LISTEN_ADDR", addr)
	t.Setenv("ALLOWED_HOSTS", hosts)
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	prevArgs, prevVolumes := os.Args, requiredVolumes
	os.Args = []string{"cert-watcher", watchSubcommand}
	requiredVolumes = mounts.Paths{Input: t.TempDir(), Output: t.TempDir()}
	t.Cleanup(func() {
		os.Args = prevArgs
		requiredVolumes = prevVolumes
	})

	returned := make(chan int, 1)
	out = captureStderr(t, func() {
		go func() { returned <- run() }()
		select {
		case code = <-returned:
		case <-time.After(10 * time.Second):
			t.Error("run() did not return: it started the watcher instead of refusing the ops settings")
		}
	})
	return code, out
}

// Serial (no t.Parallel): it uses t.Setenv and swaps os.Args, os.Stderr,
// slog.Default() and the requiredVolumes seam.
func TestRun_ops_refusal_names_the_setting_never_its_value(t *testing.T) {
	for _, tc := range []struct {
		name, addr, hosts string
		want              []string
	}{
		{name: "an address that does not bind", addr: canary, want: []string{"setting=METRICS_LISTEN_ADDR"}},
		{name: "an address with a port that does not resolve", addr: "127.0.0.1:" + canary, want: []string{"setting=METRICS_LISTEN_ADDR"}},
		{
			name: "a host entry no Host can match", addr: "127.0.0.1:0", hosts: "ok.example,http://" + canary + "/",
			want: []string{"setting=ALLOWED_HOSTS", "positions=2"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code, out := runToOpsRefusal(t, tc.addr, tc.hosts)

			if code != 1 {
				t.Errorf("run() = %d, want 1 for refused ops settings; stderr %q", code, out)
			}
			if !strings.Contains(out, "cannot start the ops listener") {
				t.Fatalf("precondition failed: run() never reached the ops refusal; stderr %q", out)
			}
			for _, want := range tc.want {
				if !strings.Contains(out, want) {
					t.Errorf("the refusal does not carry %s; stderr %q", want, out)
				}
			}
			if strings.Contains(out, canary) {
				t.Errorf("stderr quotes the rejected value: %q", out)
			}
		})
	}
}
