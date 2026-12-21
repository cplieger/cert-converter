package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/config"
	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/testcerts"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/masked"
)

// readyzCode answers one GET /readyz from h and checks the answer is a bare,
// uncached status.
func readyzCode(t *testing.T, h http.Handler) int {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/readyz", http.NoBody))
	if got := rec.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("GET /readyz Cache-Control = %q, want no-store", got)
	}
	if rec.Body.Len() != 0 {
		t.Errorf("GET /readyz body = %q, want none: the status code is the verdict", rec.Body.String())
	}
	return rec.Code
}

// cleanInput returns an input folder holding one convertible pair.
func cleanInput(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "ready", "ecdsa")
	writeCertAndKey(t, dir, "ready", certPEM, keyPEM)
	return dir
}

// TestReadyz_ready_from_the_first_finished_scan_until_shutdown pins what ready
// means: not before the first scan, not after one shutdown interrupted, ready
// once a scan finished even when it failed a conversion (which /healthz
// reports), and not ready for good from the shutdown signal on.
func TestReadyz_ready_from_the_first_finished_scan_until_shutdown(t *testing.T) {
	t.Parallel()
	st := health.NewStatus()
	signalCtx, shutdown := context.WithCancel(t.Context())
	defer shutdown()
	ready := &readiness{shutdown: signalCtx.Done()}

	if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz before the first scan = %d, want 503", got)
	}

	interrupted, stop := context.WithCancel(context.Background())
	stop()
	scanCallback(newTestScanner(cleanInput(t), t.TempDir(), "", convert.EncNameModern2023), testReporter(), st, ready)(interrupted, false)
	if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz after a scan shutdown interrupted = %d, want 503", got)
	}

	broken := t.TempDir()
	writeCertAndKey(t, broken, "broken", []byte("not a certificate"), []byte("not a private key"))
	scanCallback(newTestScanner(broken, t.TempDir(), "", convert.EncNameModern2023), testReporter(), st, ready)(t.Context(), false)
	if st.Healthy() {
		t.Fatal("precondition failed: the broken pair left the verdict healthy")
	}
	if got := readyzCode(t, ready); got != http.StatusOK {
		t.Errorf("GET /readyz after a finished scan that failed a conversion = %d, want 200", got)
	}

	shutdown()
	if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz right after the shutdown signal = %d, want 503", got)
	}
	scanCallback(newTestScanner(cleanInput(t), t.TempDir(), "", convert.EncNameModern2023), testReporter(), st, ready)(t.Context(), false)
	if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz after a clean scan that ended after the signal = %d, want 503", got)
	}
}

// TestReadyz_stays_closed_after_a_scan_that_aborts pins a scan-level abort: a
// scan that stops before reading the tree, here because /output overlaps
// /input, leaves /readyz at 503, and a later finished scan that fails a
// conversion opens it.
func TestReadyz_stays_closed_after_a_scan_that_aborts(t *testing.T) {
	t.Parallel()
	for name, outputUnder := range map[string]func(input string) string{
		"same folder": func(input string) string { return input },
		"nested":      func(input string) string { return filepath.Join(input, "out") },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			st, ready := health.NewStatus(), &readiness{}
			input := cleanInput(t)
			output := outputUnder(input)
			if err := os.MkdirAll(output, 0o750); err != nil {
				t.Fatal(err)
			}
			scanCallback(newTestScanner(input, output, "", convert.EncNameModern2023), testReporter(), st, ready)(t.Context(), false)
			if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
				t.Errorf("GET /readyz after a scan that aborted on overlapping /input and /output = %d, want 503", got)
			}

			broken := t.TempDir()
			writeCertAndKey(t, broken, "broken", []byte("not a certificate"), []byte("not a private key"))
			scanCallback(newTestScanner(broken, t.TempDir(), "", convert.EncNameModern2023), testReporter(), st, ready)(t.Context(), false)
			if got := readyzCode(t, ready); got != http.StatusOK {
				t.Errorf("GET /readyz after a later finished scan that failed a conversion = %d, want 200", got)
			}
		})
	}
}

// TestNewOpsScope_readyz_closes_before_the_ops_listener_drains pins the order
// httpserver's OpsConfig.Readyz asks for: /readyz turns 503 before the ops
// listener drains, both when the signal ends ctx and when run stops the
// listener itself on an exit with no signal.
func TestNewOpsScope_readyz_closes_before_the_ops_listener_drains(t *testing.T) {
	t.Parallel()
	for name, end := range map[string]func(signal, stopOps context.CancelFunc){
		"stop signal":         func(signal, _ context.CancelFunc) { signal() },
		"ops listener's stop": func(_, stopOps context.CancelFunc) { stopOps() },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			signalCtx, signal := context.WithCancel(t.Context())
			defer signal()
			opsCtx, stopOps, ready := newOpsScope(signalCtx)
			defer stopOps()
			ready.scanned.Store(true)
			if got := readyzCode(t, ready); got != http.StatusOK {
				t.Fatalf("GET /readyz after a finished scan = %d, want 200", got)
			}

			end(signal, stopOps)
			if opsCtx.Err() == nil {
				t.Fatal("precondition failed: the ops listener's context is still live")
			}
			if got := readyzCode(t, ready); got != http.StatusServiceUnavailable {
				t.Errorf("GET /readyz once the ops listener's context ended = %d, want 503", got)
			}
		})
	}
}

// TestReadyz_opens_after_a_scan_stopped_at_the_entry_budget pins the budget
// stop as a finished scan: the tree it stopped on stays that size across a
// restart, so holding /readyz at 503 would keep the container unready for good.
func TestReadyz_opens_after_a_scan_stopped_at_the_entry_budget(t *testing.T) {
	t.Parallel()
	input := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, name, "ecdsa")
		writeCertAndKey(t, input, name, certPEM, keyPEM)
	}
	scanner := process.New(&process.Options{
		CertsRoot:      input,
		OutRoot:        t.TempDir(),
		Password:       masked.NewSecret(""),
		Encoder:        convert.EncNameModern2023,
		Lifecycle:      outputpolicy.LifecycleWarn,
		MaxScanEntries: 2,
	})
	st, ready := health.NewStatus(), &readiness{}
	scanCallback(scanner, testReporter(), st, ready)(t.Context(), false)
	if got := readyzCode(t, ready); got != http.StatusOK {
		t.Errorf("GET /readyz after a scan stopped at MAX_SCAN_ENTRIES = %d, want 200", got)
	}
}

// TestStartOps_serves_readyz pins the route on METRICS_LISTEN_ADDR: GET and HEAD
// answer the readiness verdict and any other method gets 405.
func TestStartOps_serves_readyz(t *testing.T) {
	t.Parallel()
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(t.Context())
	reg, reporter := newMetrics(0)
	st, ready := health.NewStatus(), &readiness{}
	wait, refusal := startOps(ctx, &config.Config{MetricsListenAddr: addr}, reg, newHealthz(st, 0), ready)
	if refusal != nil {
		cancel()
		t.Fatalf("startOps(%s) = %+v", addr, refusal)
	}
	t.Cleanup(func() {
		cancel()
		wait()
	})
	client := &http.Client{Timeout: 5 * time.Second}
	status := func(method string) int {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), method, "http://"+addr+"/readyz", http.NoBody)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("%s /readyz: %v", method, err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		return resp.StatusCode
	}

	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if got := status(method); got != http.StatusServiceUnavailable {
			t.Errorf("%s /readyz before the first scan = %d, want 503", method, got)
		}
	}
	scanCallback(newTestScanner(cleanInput(t), t.TempDir(), "", convert.EncNameModern2023), reporter, st, ready)(t.Context(), false)
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if got := status(method); got != http.StatusOK {
			t.Errorf("%s /readyz after the first scan = %d, want 200", method, got)
		}
	}
	if got := status(http.MethodPost); got != http.StatusMethodNotAllowed {
		t.Errorf("POST /readyz = %d, want 405", got)
	}
}

// TestRun_serves_readyz_once_the_watcher_scanned pins run's wiring: the
// readiness the ops listener serves is the one the watcher's scans set. A real
// start runs in a child process whose first scan is held at a barrier: /readyz
// answers 503 while it is held and 200 once it is released and has ended, and
// SIGTERM then stops the child with exit code 0. While the scan is held, the
// metrics page already serves the start check's reading of a /output others can
// list.
func TestRun_serves_readyz_once_the_watcher_scanned(t *testing.T) {
	if os.Getenv(readyzChildEnv) != "" {
		runReadyzChild(t)
		return
	}
	t.Parallel()
	addr := freeAddr(t)
	statusR, statusW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer statusR.Close()
	// A file, not a bytes.Buffer, so a failure message can read it while the
	// child still writes.
	output, err := os.CreateTemp(t.TempDir(), "child")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	childLog := func() string {
		b, _ := os.ReadFile(output.Name())
		return string(b)
	}
	out := t.TempDir()
	if err := os.Chmod(out, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^"+t.Name()+"$")
	cmd.Env = append(os.Environ(), readyzChildEnv+"=1",
		"LOG_LEVEL=info", "METRICS_LISTEN_ADDR="+addr,
		readyzChildInput+"="+cleanInput(t), readyzChildOutput+"="+out,
		readyzChildMarker+"="+filepath.Join(t.TempDir(), "cert-converter.healthy"))
	cmd.ExtraFiles = []*os.File{statusW}
	cmd.Stdout, cmd.Stderr = output, output
	release, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = statusW.Close()
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
	})
	lines := make(chan string, 4)
	go func() {
		defer close(lines)
		for sc := bufio.NewScanner(statusR); sc.Scan(); {
			lines <- sc.Text()
		}
	}()
	next := func(want string) {
		t.Helper()
		select {
		case got := <-lines:
			if got != want {
				t.Fatalf("child reported %q, want %q\n%s", got, want, childLog())
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("child did not report %q within 10s\n%s", want, childLog())
		}
	}

	next(readyzChildHeld)
	client := &http.Client{Timeout: 5 * time.Second}
	readyz := func() int {
		resp, err := client.Get("http://" + addr + "/readyz")
		if err != nil {
			return 0
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if got := readyz(); got != http.StatusServiceUnavailable {
		t.Errorf("GET /readyz while the first scan of a real start is held = %d, want 503", got)
	}
	const reachSeries = `cert_converter_condition{code="data_reach_wide",id="data_dir:output"} 1` + "\n"
	if page := metricsPage(t, client, addr); !strings.Contains(page, reachSeries) {
		t.Errorf("GET /metrics while the first scan is held lacks %q, the start check's reading of a 0755 /output:\n%s", reachSeries, page)
	}
	if _, err := release.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(10 * time.Second)
	last := readyz()
	for last != http.StatusOK && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
		last = readyz()
	}
	if last != http.StatusOK {
		t.Fatalf("GET /readyz = %d 10s after the first scan was released, want 200", last)
	}
	// /readyz answers only after run's signal.NotifyContext, so SIGTERM reaches it.
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	next("exit 0")
	select {
	case err := <-exited:
		exited <- err
		if err != nil {
			t.Errorf("child after SIGTERM: %v\n%s", err, childLog())
		}
	case <-time.After(10 * time.Second):
		t.Errorf("child still running 10s after SIGTERM")
	}
}

// metricsPage is the body of GET /metrics at addr.
func metricsPage(t *testing.T, client *http.Client, addr string) string {
	t.Helper()
	resp, err := client.Get("http://" + addr + "/metrics")
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /metrics = %d, %v", resp.StatusCode, err)
	}
	return string(body)
}

// The child's environment and its status line.
const (
	readyzChildEnv    = "CERT_CONVERTER_READYZ_CHILD"
	readyzChildInput  = "CERT_CONVERTER_READYZ_INPUT"
	readyzChildOutput = "CERT_CONVERTER_READYZ_OUTPUT"
	readyzChildMarker = "CERT_CONVERTER_READYZ_MARKER"
	readyzChildHeld   = "first scan held"
)

// runReadyzChild is the child's side: it runs a real start whose first scan
// reports readyzChildHeld on fd 3 and waits for one byte on stdin, then
// reports run's exit code on fd 3. The child owns its process, so it swaps
// the globals without restoring them. PFX_PASSWORD is set here because
// TestMain clears it in the child too.
func runReadyzChild(t *testing.T) {
	t.Setenv("PFX_PASSWORD", "test-password")
	status := os.NewFile(3, "status")
	os.Args = []string{"cert-watcher", watchSubcommand}
	requiredVolumes = mounts.Paths{Input: os.Getenv(readyzChildInput), Output: os.Getenv(readyzChildOutput)}
	healthMarkerPath = os.Getenv(readyzChildMarker)
	watchCallback = func(s *process.Scanner, r *obs.Reporter, st *health.Status, ready *readiness) func(context.Context, bool) {
		scan := scanCallback(s, r, st, ready)
		var held sync.Once
		return func(ctx context.Context, polling bool) {
			held.Do(func() {
				fmt.Fprintln(status, readyzChildHeld)
				_, _ = os.Stdin.Read(make([]byte, 1))
			})
			scan(ctx, polling)
		}
	}
	fmt.Fprintf(status, "exit %d\n", run())
}
