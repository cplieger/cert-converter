package main

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/config"
	"github.com/cplieger/go/slogx/capture"
)

// listeningSockets returns the process's descriptors that are listening sockets.
func listeningSockets(t *testing.T) map[int]bool {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatal(err)
	}
	fds := make(map[int]bool)
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if on, err := syscall.GetsockoptInt(fd, syscall.SOL_SOCKET, syscall.SO_ACCEPTCONN); err == nil && on == 1 {
			fds[fd] = true
		}
	}
	return fds
}

// Serial (no t.Parallel): it swaps slog.Default(), and it finds the ops
// listener as the one listening socket startOps adds to the process.
func TestStartOps_stopped_listener_names_the_setting_never_its_value(t *testing.T) {
	// The configured form differs from the bound form (127.0.0.1:<port> or
	// [::1]:<port>), so "localhost" in the log can only be the configured string.
	const configured = "localhost:0"
	logs := capture.Default(t)
	reg, _ := newMetrics(time.Hour)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	before := listeningSockets(t)
	wait, refusal := startOps(ctx, &config.Config{MetricsListenAddr: configured}, reg, http.NotFoundHandler(), &readiness{})
	if refusal != nil {
		t.Fatalf("precondition failed: startOps refused %q: %v", configured, refusal)
	}
	var added []int
	for fd := range listeningSockets(t) {
		if !before[fd] {
			added = append(added, fd)
		}
	}
	if len(added) == 0 {
		t.Fatal("precondition failed: startOps added no listening socket")
	}
	// shutdown(2) on a listening socket fails its pending accept with EINVAL,
	// which net/http does not retry, so the ops server stops with an error.
	for _, fd := range added {
		if err := syscall.Shutdown(fd, syscall.SHUT_RD); err != nil {
			t.Fatal(err)
		}
	}
	stopped := make(chan struct{})
	go func() { wait(); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("the ops server kept running after its listener was shut down")
	}

	const msg = "ops listener stopped"
	if logs.CountLevel(slog.LevelError, msg) != 1 {
		t.Fatalf("precondition failed: want one ERROR %q record; got %q", msg, logs.Messages())
	}
	if !logs.HasAttr(msg, "setting", "METRICS_LISTEN_ADDR") {
		t.Errorf("the %q record does not carry setting=METRICS_LISTEN_ADDR", msg)
	}
	var rendered bytes.Buffer
	text := slog.NewTextHandler(&rendered, &slog.HandlerOptions{Level: slog.LevelDebug})
	for _, r := range logs.Records() {
		if err := text.Handle(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	if strings.Contains(rendered.String(), "localhost") {
		t.Errorf("the logs quote the configured METRICS_LISTEN_ADDR %q: %s", configured, rendered.String())
	}
}
