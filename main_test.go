package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/testcerts"
	"github.com/cplieger/cert-converter/internal/watch"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/masked"
	"github.com/cplieger/go/slogx/capture"
)

// --- Test helpers ---

// newTestScanner creates a scanner (with its own fresh fingerprint cache) over
// the given roots for test isolation. The scan configuration is
// process-lifetime, so it is injected at construction.
func newTestScanner(certsRoot, outRoot, password string, enc convert.EncoderType) *process.Scanner {
	return process.New(&process.Options{
		CertsRoot: certsRoot,
		OutRoot:   outRoot,
		Password:  masked.NewSecret(password),
		Encoder:   enc,
		// main always passes the parsed cfg.Lifecycle, which ParseLifecycle
		// guarantees is one of the three modes; the zero value is not.
		Lifecycle: outputpolicy.LifecycleWarn,
	})
}

// writeCertAndKey writes a .crt and .key file pair into dir and returns their paths.
func writeCertAndKey(t *testing.T, dir, base string, certPEM, keyPEM []byte) (crtPath, keyPath string) {
	t.Helper()
	crtPath = filepath.Join(dir, base+".crt")
	keyPath = filepath.Join(dir, base+".key")
	if err := os.WriteFile(crtPath, certPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return crtPath, keyPath
}

// --- Tests: scanAndSetHealth ---

// newTestMarker builds a Status mirrored to a marker in a fresh TempDir, so
// tests neither share nor touch the production marker path.
func newTestMarker(t *testing.T) (*health.Status, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "cert-converter.healthy")
	return health.NewStatus(health.WithMarker(path)), path
}

func TestScanAndSetHealth_sets_marker_after_failure_free_scan(t *testing.T) {
	t.Parallel()

	marker, markerPath := newTestMarker(t)

	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "health-test", "ecdsa")
	inDir := t.TempDir()
	outDir := t.TempDir()
	scanner := newTestScanner(inDir, outDir, "", convert.EncNameModern2023)
	writeCertAndKey(t, inDir, "test", certPEM, keyPEM)

	scanAndSetHealth(t.Context(), scanner, testReporter(), marker, false)

	if !marker.Healthy() {
		t.Error("the verdict should be healthy after a failure-free scan")
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Errorf("health marker should exist after a failure-free scan: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "test.pfx")); err != nil {
		t.Errorf("PFX should be created: %v", err)
	}
}

func TestScanAndSetHealth_clears_marker_when_scan_errors(t *testing.T) {
	t.Parallel()

	marker, markerPath := newTestMarker(t)

	// Start healthy so the assertion proves the scan error cleared it.
	marker.Set(true)
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	scanner := newTestScanner(missing, t.TempDir(), "", convert.EncNameModern2023)

	scanAndSetHealth(t.Context(), scanner, testReporter(), marker, false)

	if _, err := os.Stat(markerPath); err == nil {
		t.Error("health marker should be cleared when the input root cannot be scanned")
	}
}

// TestScanAndSetHealth_unreadable_pair_stays_healthy pins the health-neutral
// half of the unreadable-path contract end to end: an /input path the scan could
// not read is WARNed about but must never flip the marker unhealthy, because no
// restart can clear a permissions/layout misconfiguration.
//
// The WARN itself is rendered by internal/process (logInputCoverageWarnings owns
// every default-level /input-coverage diagnostic); this test asserts it still
// reaches an operator through the composition root, which is the only place the
// scan, the diagnostic and the marker meet. Its remediation must name the LAYOUT
// shapes too, not permissions alone: the count aggregates a directory occupying a
// <name>.crt path and an escaping symlink as well, and permission-only advice
// sent an operator with a layout mistake to re-check permissions that were
// already correct.
//
// The unreadable input is an escaping symlink pair (the certbot live/ ->
// archive/ layout with only live/ mounted), which the confined /input root
// refuses on every Linux UID. The previous chmod(000) construction skipped
// whenever the suite ran as root, which is exactly where this assertion is
// needed: both halves — Unreadable staying healthy and the aggregate WARN —
// could regress unobserved there.
// Serial (no t.Parallel): it swaps the process-global slog default.
func TestScanAndSetHealth_unreadable_pair_stays_healthy(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("os.Root symlink-confinement behavior is Linux-specific")
	}

	marker, markerPath := newTestMarker(t)
	marker.Set(false) // start unhealthy; a failure-free scan must restore health

	base := t.TempDir()
	inDir := filepath.Join(base, "live")
	archive := filepath.Join(base, "archive")
	outDir := t.TempDir()
	if err := os.Mkdir(inDir, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(archive, 0o750); err != nil {
		t.Fatal(err)
	}
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "unreadable", "ecdsa")
	certPath, keyPath := writeCertAndKey(t, archive, "unreadable", certPEM, keyPEM)
	if err := os.Symlink(certPath, filepath.Join(inDir, "unreadable.crt")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(keyPath, filepath.Join(inDir, "unreadable.key")); err != nil {
		t.Fatal(err)
	}

	// The remediation hint is the only observable effect of the Unreadable
	// branch, so capture the default logger to pin it.
	logs := capture.Default(t)
	scanner := newTestScanner(inDir, outDir, "", convert.EncNameModern2023)

	scanAndSetHealth(t.Context(), scanner, testReporter(), marker, false)

	// CountExact, not Count: the record must be one line, not a second one that
	// merely contains the message.
	const unreadableMsg = "some /input paths were unreadable and were skipped; health is unaffected unless a skipped path had a standing conversion failure"
	if n := logs.CountLevel(slog.LevelWarn, unreadableMsg); n != 1 {
		t.Errorf("a scan with one unreadable pair logged %d WARN records with the message %q, want exactly 1; got logs %q",
			n, unreadableMsg, logs.Messages())
	}
	if n := logs.CountExact(unreadableMsg); n != 1 {
		t.Errorf("a scan with one unreadable pair logged %d records exactly matching the message %q, want 1; got logs %q",
			n, unreadableMsg, logs.Messages())
	}
	if !logs.HasAttr(unreadableMsg, "unreadable", "1") {
		t.Errorf("the unreadable aggregate does not report unreadable=1 for one escaping pair; got logs %q", logs.Messages())
	}
	if !logs.AttrContains(unreadableMsg, "remediation", "check /input permissions") {
		t.Errorf("the unreadable aggregate carries no actionable remediation attr; got logs %q", logs.Messages())
	}
	// The layout half of the same hint. The count aggregates shapes that are not
	// permission problems at all (a directory occupying a <name>.crt path, a symlink
	// out of the mount), and their per-path diagnosis is Debug-only, so this attr is
	// the only default-level place that advice exists.
	if !logs.AttrContains(unreadableMsg, "remediation", "not a directory or a symlink out of it") {
		t.Errorf("the unreadable aggregate's remediation covers permissions only, so an operator with a layout mistake"+
			" re-checks permissions that are already correct; got logs %q", logs.Messages())
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("marker must stay healthy when only Unreadable>0 and no conversion failed: %v", err)
	}
}

// TestScanAndSetHealth_clears_marker_after_conversion_failure pins the
// composition scanAndSetHealth performs between Scanner.Run, healthyAfterScan
// and Marker.Set on the result.Failed > 0, err == nil path: malformed
// certificate material converts nothing and must clear the marker. Without it,
// replacing marker.Set(healthyAfterScan(result)) with marker.Set(true) keeps
// every other test in this file green.
func TestScanAndSetHealth_clears_marker_after_conversion_failure(t *testing.T) {
	t.Parallel()

	marker, markerPath := newTestMarker(t)
	marker.Set(true) // start healthy so the assertion proves the failure cleared it
	inDir := t.TempDir()
	outDir := t.TempDir()
	writeCertAndKey(t, inDir, "broken", []byte("not a certificate"), []byte("not a private key"))
	scanner := newTestScanner(inDir, outDir, "", convert.EncNameModern2023)

	scanAndSetHealth(t.Context(), scanner, testReporter(), marker, false)

	if marker.Healthy() {
		t.Error("the verdict should be unhealthy when a certificate conversion fails")
	}
	if _, err := os.Stat(markerPath); err == nil {
		t.Error("health marker should be cleared when a certificate conversion fails")
	}
}

// TestScanAndSetHealth_clean_scan_emits_no_unreadable_warning pins the NEGATIVE
// half of the unreadable WARN, which its positive twin above cannot: a scan
// with nothing unreadable must not emit that message at all, or a warn-level
// reader is told of a fault on every clean cycle. The guard itself lives in
// internal/process (logInputCoverageWarnings); this is the composition-root
// assertion that a clean cycle is silent all the way through, which no
// package-level test of that function can make.
// Serial (no t.Parallel): it swaps the process-global slog default.
func TestScanAndSetHealth_clean_scan_emits_no_unreadable_warning(t *testing.T) {
	marker, markerPath := newTestMarker(t)

	inDir, outDir := t.TempDir(), t.TempDir()
	// The output directory's own mode is fixture noise here, but the scan warns when
	// anyone besides its owner can reach /output, and what t.TempDir creates depends
	// on the host (an inherited ACL widens it). Pinned owner-only so the "quiet at
	// warn level" assertion below observes the scan's own conclusions only.
	if err := os.Chmod(outDir, 0o700); err != nil {
		t.Fatalf("setup: Chmod(outDir): %v", err)
	}
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "clean", "ecdsa")
	writeCertAndKey(t, inDir, "clean", certPEM, keyPEM)
	scanner := newTestScanner(inDir, outDir, "", convert.EncNameModern2023)

	logs := capture.Default(t)

	scanAndSetHealth(t.Context(), scanner, testReporter(), marker, false)

	const unreadableMsg = "some /input paths were unreadable and were skipped; health is unaffected unless a skipped path had a standing conversion failure"
	if n := logs.Count(unreadableMsg); n != 0 {
		t.Errorf("a scan with nothing unreadable logged %d records mentioning %q, want 0: operators alert on that message, so it must stay specific to Unreadable > 0; got logs %q",
			n, unreadableMsg, logs.Messages())
	}
	if n := logs.CountLevel(slog.LevelWarn, ""); n != 0 {
		t.Errorf("a clean scan logged %d WARN records %q, want none: a healthy cycle must be quiet at warn level", n, logs.Messages())
	}
	if _, err := os.Stat(markerPath); err != nil {
		t.Fatalf("a clean scan must still set the health marker: %v", err)
	}
}

// TestScanAndSetHealth_cancelled_context_leaves_marker_untouched pins the
// shutdown contract: a cancelled scan is not a conversion failure, so the
// marker keeps whatever value the last completed scan gave it.
func TestScanAndSetHealth_cancelled_context_leaves_marker_untouched(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name             string
		initiallyHealthy bool
	}{
		{name: "healthy marker stays healthy", initiallyHealthy: true},
		{name: "unhealthy marker stays unhealthy", initiallyHealthy: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			marker, markerPath := newTestMarker(t)
			marker.Set(tc.initiallyHealthy)

			inDir, outDir := t.TempDir(), t.TempDir()
			certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "cancelled", "ecdsa")
			writeCertAndKey(t, inDir, "cancelled", certPEM, keyPEM)
			scanner := newTestScanner(inDir, outDir, "", convert.EncNameModern2023)

			ctx, cancel := context.WithCancel(context.Background())
			cancel()

			scanAndSetHealth(ctx, scanner, testReporter(), marker, false)

			_, statErr := os.Stat(markerPath)
			if gotHealthy := statErr == nil; gotHealthy != tc.initiallyHealthy {
				t.Errorf("marker healthy after cancelled scan = %v, want prior state %v (stat error: %v)",
					gotHealthy, tc.initiallyHealthy, statErr)
			}
		})
	}
}

// TestDrainOnShutdown_drops_a_healthy_scan_that_ends_after_the_signal pins the
// shutdown order: health turns unhealthy when the signal context ends, so a
// scan still in flight that then finishes cleanly cannot write the marker back.
func TestDrainOnShutdown_drops_a_healthy_scan_that_ends_after_the_signal(t *testing.T) {
	t.Parallel()

	marker, markerPath := newTestMarker(t)
	marker.Set(true)

	signalCtx, cancel := context.WithCancel(t.Context())
	drainOnShutdown(signalCtx, marker)
	cancel()

	deadline := time.Now().Add(5 * time.Second)
	for marker.Healthy() {
		if time.Now().After(deadline) {
			t.Fatal("the verdict is still healthy 5s after the signal context ended")
		}
		time.Sleep(time.Millisecond)
	}

	inDir, outDir := t.TempDir(), t.TempDir()
	certPEM, keyPEM := testcerts.GenerateSelfSignedCert(t, "draining", "ecdsa")
	writeCertAndKey(t, inDir, "draining", certPEM, keyPEM)
	scanAndSetHealth(t.Context(), newTestScanner(inDir, outDir, "", convert.EncNameModern2023), testReporter(), marker, false)

	if marker.Healthy() {
		t.Error("a clean scan ending after the signal should leave the verdict unhealthy")
	}
	if _, err := os.Stat(markerPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("health marker should stay absent after the signal, stat error: %v", err)
	}
}

// TestDispatchArgs pins the argv policy behind the runProbe seam: the watch
// subcommand starts the watcher, the health subcommand probes the marker at
// /dev/shm/cert-converter.healthy, and everything else (an unrecognized
// argument, a trailing operand, or a bare argv with no subcommand at all) is a
// usage error that never probes and never starts a watcher. The usage error is
// written to stderr, so argv dispatch must emit no log records at all. No
// t.Parallel: it swaps the package-level runProbe var and slog.Default().
func TestDispatchArgs(t *testing.T) {
	const wantPath = "/dev/shm/cert-converter.healthy"
	for _, tc := range []struct {
		name      string
		args      []string
		wantProbe bool
		wantCode  int
	}{
		{"watch starts the watcher", []string{"cert-watcher", "watch"}, false, continueToWatcher},
		{"health probes the marker", []string{"cert-watcher", "health"}, true, continueToWatcher},
		// The image's CMD supplies `watch`, so nothing legitimate invokes the
		// binary without a subcommand; a bare argv would otherwise remove the
		// resident watcher's marker and attach a second watcher.
		{"a bare argv is a usage error and never starts a watcher", []string{"cert-watcher"}, false, exitUsage},
		{"typo is a usage error and never starts a watcher", []string{"cert-watcher", "helth"}, false, exitUsage},
		// The subcommand must consume the whole of argv or the invocation is a
		// usage error.
		{"health with a trailing argument is a usage error", []string{"cert-watcher", "health", "typo"}, false, exitUsage},
		{"watch with a trailing argument is a usage error", []string{"cert-watcher", "watch", "typo"}, false, exitUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture.Default(t)

			gotPath, probed := "", false
			prev := runProbe
			runProbe = func(path string, _ time.Duration) {
				probed, gotPath = true, path
			}
			t.Cleanup(func() { runProbe = prev })

			gotCode := dispatchArgs(tc.args)

			if probed != tc.wantProbe {
				t.Errorf("dispatchArgs(%q) probed = %v, want %v", tc.args, probed, tc.wantProbe)
			}
			if tc.wantProbe && gotPath != wantPath {
				t.Errorf("dispatchArgs(%q) probed %q, want %q", tc.args, gotPath, wantPath)
			}
			if logs.Len() != 0 {
				t.Errorf("dispatchArgs(%q) logged %v, want no log records: the usage error goes to stderr", tc.args, logs.Messages())
			}
			if gotCode != tc.wantCode {
				t.Errorf("dispatchArgs(%q) = %d, want %d", tc.args, gotCode, tc.wantCode)
			}
		})
	}
}

// TestDispatchArgs_arms_the_marker_lease pins the staleness deadline the health
// subcommand hands the probe: three guaranteed recheck cadences, 18h on the
// default 6h cadence and 72h when FALLBACK_SCAN_HOURS switches the routine
// rescan off or asks for more than the 24h floor, because the watcher still
// reconciles on that floor and every reconciliation refreshes the marker. A zero
// lease would disarm the deadline and let a wedged watcher stay healthy, so the
// lease is never zero. No t.Parallel: it swaps runProbe and mutates the
// environment.
func TestDispatchArgs_arms_the_marker_lease(t *testing.T) {
	for _, tc := range []struct {
		name          string
		fallbackHours string
		want          time.Duration
	}{
		{"the default cadence arms 18h", "", 18 * time.Hour},
		{"a 1h cadence arms 3h", "1", 3 * time.Hour},
		{"a disabled fallback arms three 24h floors", "0", 72 * time.Hour},
		{"a cadence above the floor is capped to three floors", "87600", 72 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("FALLBACK_SCAN_HOURS", tc.fallbackHours)

			var got time.Duration
			probed := false
			prev := runProbe
			runProbe = func(_ string, maxAge time.Duration) {
				probed, got = true, maxAge
			}
			t.Cleanup(func() { runProbe = prev })

			_ = dispatchArgs([]string{"cert-watcher", "health"})

			if !probed {
				t.Fatalf("dispatchArgs([health]) did not probe with FALLBACK_SCAN_HOURS=%q", tc.fallbackHours)
			}
			if got != tc.want {
				t.Errorf("dispatchArgs([health]) with FALLBACK_SCAN_HOURS=%q armed a %v lease, want %v", tc.fallbackHours, got, tc.want)
			}
		})
	}
}

// TestDispatchArgs_health_probe_emits_no_startup_diagnostics pins the reason the
// FALLBACK_SCAN_HOURS diagnostics live in config.Load rather than in the parser:
// the health subcommand derives its marker lease from config.FallbackInterval on
// EVERY probe, which under Docker's healthcheck is roughly every 30 seconds for
// the life of the container. A misconfigured or above-ceiling value must not turn
// that into a repeating startup-shaped WARN. No t.Parallel: it swaps runProbe,
// slog.Default() and the environment.
func TestDispatchArgs_health_probe_emits_no_startup_diagnostics(t *testing.T) {
	for _, raw := range []string{"abc", "-1", "87601", "999999999999999999999999999999", "0", "12", ""} {
		t.Run("FALLBACK_SCAN_HOURS="+raw, func(t *testing.T) {
			t.Setenv("FALLBACK_SCAN_HOURS", raw)

			prev := runProbe
			runProbe = func(string, time.Duration) {}
			t.Cleanup(func() { runProbe = prev })

			logs := capture.Default(t)

			_ = dispatchArgs([]string{"cert-watcher", "health"})

			if logs.Len() != 0 {
				t.Errorf("the health subcommand with FALLBACK_SCAN_HOURS=%q logged %v, want no records: "+
					"config diagnostics belong to startup, and this runs on every healthcheck",
					raw, logs.Messages())
			}
		})
	}
}

// captureStderr redirects os.Stderr to a temp file for the duration of fn and
// returns everything written to it. A temp file rather than an os.Pipe: a pipe
// blocks its writer once the buffer fills, which would deadlock the test.
func captureStderr(t *testing.T, fn func()) string {
	t.Helper()
	f, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	prev := os.Stderr
	os.Stderr = f
	defer func() { os.Stderr = prev }()
	fn()
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	out, err := os.ReadFile(f.Name())
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestDispatchArgs_usage_error_names_the_offending_argument pins the usage
// diagnostic, which is the only operator-visible output of the reject path: the
// rejected token is named by position on stderr and the two usage lines follow it, so
// a mistyped HEALTHCHECK override is diagnosable from the container log instead
// of being a bare exit 2. It also pins that the reject path never probes.
// Serial (no t.Parallel): it swaps the process-global os.Stderr and runProbe.
func TestDispatchArgs_usage_error_names_the_offending_argument(t *testing.T) {
	for _, tc := range []struct {
		name      string
		args      []string
		wantParts []string
	}{
		{
			name:      "a bare argv says no subcommand was given and names both",
			args:      []string{"cert-watcher"},
			wantParts: []string{"no subcommand given", "usage: cert-watcher", "cert-watcher watch", "cert-watcher health"},
		},
		{
			name:      "an unrecognized argument is named by position",
			args:      []string{"cert-watcher", "helth"},
			wantParts: []string{"argument 1 is not a subcommand", "usage: cert-watcher", "cert-watcher health"},
		},
		{
			name:      "trailing operands are named by position",
			args:      []string{"cert-watcher", "health", "typo"},
			wantParts: []string{"health takes no arguments; found extra input at position 2", "usage: cert-watcher", "cert-watcher health"},
		},
		{
			name:      "trailing operands after watch are named by position too",
			args:      []string{"cert-watcher", "watch", "typo"},
			wantParts: []string{"watch takes no arguments; found extra input at position 2", "usage: cert-watcher", "cert-watcher watch"},
		},
		{
			name:      "an unrecognized argument is named even with trailing operands",
			args:      []string{"cert-watcher", "helth", "now"},
			wantParts: []string{"argument 1 is not a subcommand", "usage: cert-watcher"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prev := runProbe
			runProbe = func(string, time.Duration) {
				t.Error("a usage error must never probe the health marker")
			}
			t.Cleanup(func() { runProbe = prev })

			var code int
			out := captureStderr(t, func() { code = dispatchArgs(tc.args) })

			if code != exitUsage {
				t.Errorf("dispatchArgs(%q) = %d, want %d", tc.args, code, exitUsage)
			}
			for _, want := range tc.wantParts {
				if !strings.Contains(out, want) {
					t.Errorf("dispatchArgs(%q) stderr = %q, want it to contain %q", tc.args, out, want)
				}
			}
		})
	}
}

// TestReportWatchExit_announces_dead_change_detection_exactly_once pins the
// boundary decision this app makes about the loudest thing it ever says: main is
// the ONLY author of the dead-change-detection announcement, because main is
// what acts on it (exit 1 for a restart). internal/watch returns the condition
// and says nothing.
//
// The four contracts, all operator-visible:
//   - Exactly ONE ERROR record per dead-detection event. A second one, here or
//     in internal/watch, double-counts the CertConverterChangeDetectionDead
//     alert and lets the two wordings drift apart again.
//   - The message keeps the exact "change detection is dead" wording that alert
//     matches, and the specific loss travels in the error attr.
//   - The FALLBACK_SCAN_HOURS remediation still reaches the operator on every
//     loss that carries one (both disabled-fallback losses do), and is absent on
//     the paths that have none — a dead fsnotify fd is not something the operator
//     misconfigured.
//   - A shutdown (nil error) says only that it is shutting down, at Info. If it
//     announced dead change detection, every SIGTERM would fire a critical alert.
//
// Serial (no t.Parallel): it swaps the process-global slog default.
func TestReportWatchExit_announces_dead_change_detection_exactly_once(t *testing.T) {
	const deadMsg = "watcher stopped without a shutdown signal; change detection is dead, exiting for a restart"

	for _, tc := range []struct {
		name            string
		runErr          error
		wantCode        int
		wantRemediation string
	}{
		{
			name:            "the disabled-fallback loss carries its remediation",
			runErr:          &watch.LostError{Cause: "no fsnotify watch could be established and the periodic rescan is disabled", Remediation: "unset FALLBACK_SCAN_HOURS (or set it above 0)"},
			wantCode:        1,
			wantRemediation: "FALLBACK_SCAN_HOURS",
		},
		{
			name:     "a dead fsnotify channel has no remediation to give",
			runErr:   &watch.LostError{Cause: "the fsnotify events channel closed"},
			wantCode: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := capture.Default(t)

			if got := reportWatchExit(t.Context(), tc.runErr); got != tc.wantCode {
				t.Errorf("reportWatchExit(%v) = %d, want %d", tc.runErr, got, tc.wantCode)
			}

			if n := logs.CountLevel(slog.LevelError, ""); n != 1 {
				t.Fatalf("reportWatchExit(%v) logged %d ERROR records %v, want exactly 1: the alert counts lines, so a second announcement double-counts one event",
					tc.runErr, n, logs.Messages())
			}
			if n := logs.CountExact(deadMsg); n != 1 {
				t.Errorf("reportWatchExit(%v) logged %d records with the exact message %q, want 1 (logs %v)",
					tc.runErr, n, deadMsg, logs.Messages())
			}
			if !logs.AttrContains(deadMsg, "error", "change detection lost") {
				t.Errorf("reportWatchExit(%v) ERROR does not name which loss occurred (logs %v)", tc.runErr, logs.Messages())
			}
			gotRemediation, hasRemediation := logs.AttrValue(deadMsg, "remediation")
			if tc.wantRemediation == "" {
				if hasRemediation {
					t.Errorf("reportWatchExit(%v) attached remediation %q, want none: nothing the operator configured caused this loss",
						tc.runErr, gotRemediation)
				}
				return
			}
			if !strings.Contains(gotRemediation, tc.wantRemediation) {
				t.Errorf("reportWatchExit(%v) remediation = %q, want it to name %q so the operator can fix the state that produced it",
					tc.runErr, gotRemediation, tc.wantRemediation)
			}
		})
	}

	t.Run("an error that is not a LostError still exits non-zero, announced once", func(t *testing.T) {
		logs := capture.Default(t)
		// The half the *LostError cases above cannot pin: reportWatchExit branches on
		// errors.As only to DECORATE the record with a remediation, so every non-nil
		// error must reach the same exit code and the same single announcement. This
		// case replaces the bare-sentinel one the ErrWatchLost removal deleted (l-f12),
		// which was the table's only error of another type — it cannot be a table row,
		// because the shared body asserts the error attr names "change detection lost",
		// which no foreign-typed error carries.
		runErr := errors.New("a loss shape this app does not model")

		if got := reportWatchExit(t.Context(), runErr); got != 1 {
			t.Errorf("reportWatchExit(%v) = %d, want 1: any non-shutdown exit is dead change detection, whatever the error's type", runErr, got)
		}
		if n := logs.CountLevel(slog.LevelError, ""); n != 1 {
			t.Fatalf("reportWatchExit(%v) logged %d ERROR records %v, want exactly 1: the alert counts lines", runErr, n, logs.Messages())
		}
		if n := logs.CountExact(deadMsg); n != 1 {
			t.Errorf("reportWatchExit(%v) logged %d records with the message %q, want 1 (logs %v)", runErr, n, deadMsg, logs.Messages())
		}
		if got, has := logs.AttrValue(deadMsg, "remediation"); has {
			t.Errorf("reportWatchExit(%v) attached remediation %q, want none: only a *LostError carries one", runErr, got)
		}
	})

	t.Run("a shutdown says nothing about dead change detection", func(t *testing.T) {
		logs := capture.Default(t)
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if got := reportWatchExit(ctx, nil); got != 0 {
			t.Errorf("reportWatchExit(nil) = %d, want 0: a clean shutdown is not a failure", got)
		}
		if n := logs.CountLevel(slog.LevelError, ""); n != 0 {
			t.Errorf("reportWatchExit(nil) logged %d ERROR records %v, want 0: a SIGTERM must not fire the critical dead-detection alert", n, logs.Messages())
		}
		if logs.Contains("change detection") {
			t.Errorf("reportWatchExit(nil) mentioned change detection in %v; the alert matcher would fire on a graceful stop", logs.Messages())
		}
		if n := logs.CountLevel(slog.LevelInfo, "shutting down"); n != 1 {
			t.Errorf("reportWatchExit(nil) logged %d INFO shutdown records %v, want 1 so the stop is still visible", n, logs.Messages())
		}
	})
}

// TestReportWatchExit_shutdown_names_the_cancellation_cause pins the only
// operator-visible detail of the clean-shutdown path: the reason attr names
// WHICH signal stopped the container. reportWatchExit reports
// context.Cause(ctx), which signal.NotifyContext sets to the signal that was
// received; replacing it with ctx.Err() or dropping the attr turns every stop
// into an indistinguishable "context canceled" and leaves the rest of this
// file green.
// Serial (no t.Parallel): it swaps the process-global slog default.
func TestReportWatchExit_shutdown_names_the_cancellation_cause(t *testing.T) {
	logs := capture.Default(t)

	// A distinguishable cause: for a plain cancel(), context.Cause(ctx) and
	// ctx.Err() both render as "context canceled".
	ctx, cancel := context.WithCancelCause(context.Background())
	cancel(errors.New("terminated-under-test"))

	if got := reportWatchExit(ctx, nil); got != 0 {
		t.Fatalf("reportWatchExit(nil) = %d, want 0: a clean shutdown is not a failure", got)
	}
	if !logs.AttrContains("shutting down", "reason", "terminated-under-test") {
		t.Errorf("the shutdown record carries no cancellation cause in its reason attr, so an operator cannot tell which signal stopped the container; got logs %q", logs.Messages())
	}
}

func TestHealthyAfterScan(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		in   process.ScanResult
		want bool
	}{
		{"clean scan is healthy", process.ScanResult{Total: 3, Converted: 3}, true},
		{"conversion failure clears health", process.ScanResult{Total: 2, Converted: 1, Failed: 1}, false},
		{"unreadable path alone stays healthy", process.ScanResult{Total: 1, Converted: 1, Unreadable: 1}, true},
		{"failure stays unhealthy even with unreadable", process.ScanResult{Failed: 2, Unreadable: 3}, false},
		{"orphan-only scan stays healthy", process.ScanResult{Total: 1, Orphan: 1}, true},
		// The /output-side member of the health-neutral family: a prior bundle this app
		// could not replace, that it never proved wrong (its bytes matched, or it could not
		// read them at all), where the volume refused the write for a reason no restart
		// clears. No restart grants the UID ownership, frees a full volume or remounts a
		// read-only one, so restarting would loop forever on a condition it cannot clear —
		// the mistake the unreadable case above exists to avoid, in the shapes
		// TestScannerRun_when_the_repairing_rewrite_is_also_refused and
		// TestScannerRun_when_an_unverifiable_bundle_cannot_be_rewritten produce
		// (Unwritable 1, Failed 0). Those tests assert the counts; this one asserts what
		// health does with them.
		{"refused output replacement stays healthy", process.ScanResult{Total: 1, Unwritable: 1}, true},
		{"failure stays unhealthy even with unwritable", process.ScanResult{Total: 2, Failed: 1, Unwritable: 1}, false},
		// A collision is operator ambiguity this app refuses to arbitrate: the
		// contested output name converts nothing, a consumer keeps reading
		// whatever is there, and no restart resolves it — unhealthy is the only
		// signal that reaches an orchestrator.
		{"output name collision clears health", process.ScanResult{Total: 2, Collided: 2}, false},
		{"collision stays unhealthy even when siblings converted", process.ScanResult{Total: 3, Converted: 1, Collided: 2}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := healthyAfterScan(&tc.in); got != tc.want {
				t.Errorf("healthyAfterScan(%+v) = %v, want %v", tc.in, got, tc.want)
			}
		})
	}
}

// TestRun_argv_dispatch_precedes_the_log_level_diagnostic pins the ORDER of
// run()'s first two steps, which nothing else in this package can see: the
// invalid-LOG_LEVEL WARN sits BELOW the argv dispatch on purpose, because the
// health subcommand re-reads LOG_LEVEL on every probe (roughly every 30s under
// the image's HEALTHCHECK), so a WARN above the dispatch turns one startup line
// into a permanent stream. TestDispatchArgs_health_probe_emits_no_startup_diagnostics
// calls dispatchArgs directly and therefore cannot see the ordering at all:
// moving those three lines up in run() leaves this whole file green without
// this test.
//
// The unrecognized-argument path is the cheap way in: dispatchArgs returns
// exitUsage, so run() returns before it touches the health marker, the config,
// or the /input and /output mounts. Asserting the usage line first is
// the precondition that keeps the absence assertion from passing vacuously.
// Serial (no t.Parallel): it uses t.Setenv and swaps os.Args, os.Stderr and the
// process-global slog default.
func TestRun_argv_dispatch_precedes_the_log_level_diagnostic(t *testing.T) {
	t.Setenv("LOG_LEVEL", "bogus")

	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	prevArgs := os.Args
	os.Args = []string{"cert-watcher", "helth"}
	t.Cleanup(func() { os.Args = prevArgs })

	var code int
	out := captureStderr(t, func() { code = run() })

	if code != exitUsage {
		t.Fatalf("run() with an unrecognized argument = %d, want %d; stderr %q", code, exitUsage, out)
	}
	if !strings.Contains(out, "argument 1 is not a subcommand") {
		t.Fatalf("precondition failed: run() never reached the argv dispatch; stderr %q", out)
	}
	if strings.Contains(out, "invalid LOG_LEVEL") {
		t.Errorf("run() diagnosed LOG_LEVEL before dispatching argv, so every health probe would reprint the startup WARN; stderr %q", out)
	}
}

// runWithUnusablePassword runs the watcher path with no usable PFX password and
// an invalid LOG_LEVEL, and returns its exit code and stderr.
func runWithUnusablePassword(t *testing.T) (code int, out string) {
	t.Helper()
	t.Setenv("LOG_LEVEL", "bogus")

	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	prevArgs := os.Args
	os.Args = []string{"cert-watcher", watchSubcommand}
	t.Cleanup(func() { os.Args = prevArgs })

	out = captureStderr(t, func() { code = run() })

	return code, out
}

// startupFailureOutput is runWithUnusablePassword's stderr.
func startupFailureOutput(t *testing.T) string {
	t.Helper()
	_, out := runWithUnusablePassword(t)
	return out
}

func TestRun_startup_failure_diagnoses_the_configuration_and_exits_nonzero(t *testing.T) {
	code, out := runWithUnusablePassword(t)

	if code != 1 {
		t.Errorf("run() with an unusable PFX password = %d, want 1 so the orchestrator does not read the stop as a clean shutdown; stderr %q", code, out)
	}
	if !strings.Contains(out, "invalid configuration") {
		t.Errorf("run() refused to start without naming the configuration as the cause; stderr %q", out)
	}
	if !strings.Contains(out, "PFX_ALLOW_EMPTY_PASSWORD") {
		t.Errorf("the configuration ERROR does not carry the underlying cause, so an operator cannot tell WHICH setting is wrong; stderr %q", out)
	}
	if !strings.Contains(out, "invalid LOG_LEVEL") {
		t.Errorf("run() started the watcher path without diagnosing the invalid LOG_LEVEL, the only signal the value was misspelled; stderr %q", out)
	}
}

// TestRun_unreadable_secret_file_refusal_omits_the_path pins that the
// invalid-configuration ERROR for an unreadable secret file, on either password
// pair, names both variables and never the path or the competing password. The
// fixture path holds an LF and U+202E so a regression also trips the rune
// checks.
//
// Serial (no t.Parallel): it swaps os.Args, os.Stderr and slog.Default(), and uses
// t.Setenv.
func TestRun_unreadable_secret_file_refusal_omits_the_path(t *testing.T) {
	for _, pair := range []struct{ key, file, basename, competing string }{
		{"PFX_PASSWORD", "PFX_PASSWORD_FILE", "gone-output-secret.txt", "sentinel-competing-output-password"},
		{"INPUT_PFX_PASSWORD", "INPUT_PFX_PASSWORD_FILE", "gone-input-secret.txt", "sentinel-competing-input-password"},
	} {
		t.Run(pair.file, func(t *testing.T) {
			t.Setenv("LOG_LEVEL", "info")
			// The input pair is resolved after the output one, which must be usable
			// for the input refusal to be the one reported.
			t.Setenv("PFX_PASSWORD", "sentinel-valid-output-password")
			t.Setenv(pair.key, pair.competing)
			// Deliberately never created, so the refusal is the unreadable-file one.
			secretPath := filepath.Join(t.TempDir(), "secret\n\u202e"+pair.basename)
			t.Setenv(pair.file, secretPath)
			capture.SwapDefault(t, slog.New(slog.DiscardHandler))
			prevArgs := os.Args
			os.Args = []string{"cert-watcher", watchSubcommand}
			t.Cleanup(func() { os.Args = prevArgs })

			var code int
			out := captureStderr(t, func() { code = run() })

			if code != 1 {
				t.Errorf("run() with an unreadable %s = %d, want 1; stderr %q", pair.file, code, out)
			}
			if !strings.Contains(out, "invalid configuration") {
				t.Fatalf("run() refused to start without the invalid-configuration record this test reads; stderr %q", out)
			}
			if want := "secret " + pair.key + " from " + pair.file + ": secret file could not be read: open:"; !strings.Contains(out, want) {
				t.Errorf("the invalid-configuration record does not name %s, %s and the failed step (want %q); stderr %q", pair.key, pair.file, want, out)
			}
			for _, leak := range []string{pair.basename, filepath.Dir(secretPath), pair.competing} {
				if strings.Contains(out, leak) {
					t.Errorf("the invalid-configuration record holds %q, the secret file path or the competing password; stderr %q", leak, out)
				}
			}
			// Both the raw runes and the escapes production's TextHandler renders them as:
			// either form means some part of the operator-supplied path reached the log.
			for _, unsafe := range []string{"\u202e", `\u202e`, `\n`} {
				if strings.Contains(out, unsafe) {
					t.Errorf("stderr holds %q, so the operator-supplied path reached the log un-sanitized; stderr %q", unsafe, out)
				}
			}
		})
	}
}

// runWithMissingOutputVolume runs the watcher path with /output absent and
// returns its exit code, stderr and the absent path.
func runWithMissingOutputVolume(t *testing.T) (code int, out, absentOutput string) {
	t.Helper()
	absentOutput = filepath.Join(t.TempDir(), "absent-output")
	code, out = runWithOutputVolume(t, absentOutput)
	return code, out, absentOutput
}

// linkedOutputVolumeOutput is run's stderr with /output a link to a usable directory.
func linkedOutputVolumeOutput(t *testing.T) string {
	t.Helper()
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	_, out := runWithOutputVolume(t, link)
	return out
}

// TestRun_refuses_to_start_when_the_output_volume_is_a_link pins that run acts
// on the link refusal: exit 1 before any scan, naming the path.
// Serial (no t.Parallel): it swaps os.Args, os.Stderr, slog.Default() and the
// requiredVolumes seam, and uses t.Setenv.
func TestRun_refuses_to_start_when_the_output_volume_is_a_link(t *testing.T) {
	link := filepath.Join(t.TempDir(), "output")
	if err := os.Symlink(t.TempDir(), link); err != nil {
		t.Fatal(err)
	}
	code, out := runWithOutputVolume(t, link)
	if code != 1 || !strings.Contains(out, "required volume is a symbolic link; refusing to start") || !strings.Contains(out, link) {
		t.Errorf("run() with /output a link = %d, want 1 with the link refusal naming %q; stderr %q", code, link, out)
	}
}

// runWithOutputVolume runs run() with output as the /output mount and a usable
// /input, and returns its exit code and stderr.
func runWithOutputVolume(t *testing.T, output string) (code int, out string) {
	t.Helper()
	t.Setenv("LOG_LEVEL", "info")
	t.Setenv("PFX_PASSWORD", "test-password")

	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	prevArgs, prevVolumes := os.Args, requiredVolumes
	os.Args = []string{"cert-watcher", watchSubcommand}
	requiredVolumes = mounts.Paths{
		Input:  t.TempDir(),
		Output: output,
	}
	t.Cleanup(func() {
		os.Args = prevArgs
		requiredVolumes = prevVolumes
	})

	// run() is called on a goroutine with a deadline because the failure mode
	// under test is "it started the watcher anyway": w.Run blocks until a signal
	// arrives, so a dropped guard would hang this test instead of failing it.
	returned := make(chan int, 1)
	out = captureStderr(t, func() {
		go func() { returned <- run() }()
		select {
		case code = <-returned:
		case <-time.After(10 * time.Second):
			t.Error("run() did not return with an unusable output mount: it started the watcher instead of refusing")
		}
	})

	return code, out
}

// missingVolumeOutput is runWithMissingOutputVolume's stderr.
func missingVolumeOutput(t *testing.T) string {
	t.Helper()
	_, out, _ := runWithMissingOutputVolume(t)
	return out
}

// TestRun_refuses_to_start_when_a_required_volume_is_missing pins the branch that
// ACTS on mounts.Verify's verdict: run() must return 1 before it builds a scanner
// or a watcher, because starting anyway converts nothing and restart-loops
// forever on a condition a restart cannot clear. It also pins the startup INFO
// line, the operator's only statement of the effective configuration.
// Serial (no t.Parallel): it swaps os.Args, os.Stderr, slog.Default() and the
// requiredVolumes seam, and uses t.Setenv.
func TestRun_refuses_to_start_when_a_required_volume_is_missing(t *testing.T) {
	code, out, absentOutput := runWithMissingOutputVolume(t)

	if code != 1 {
		t.Errorf("run() with a missing output mount = %d, want 1: starting anyway converts nothing and restart-loops forever; stderr %q", code, out)
	}
	if !strings.Contains(out, "required volume is missing or not a directory") {
		t.Fatalf("precondition failed: run() never reached the volume guard; stderr %q", out)
	}
	if !strings.Contains(out, absentOutput) {
		t.Errorf("the refusal does not name the missing path, so the operator cannot fix it; stderr %q", out)
	}
	// The startup line is the operator's only statement of the effective
	// configuration; every attr below is a setting they could have got wrong.
	if !strings.Contains(out, "starting cert watcher") {
		t.Fatalf("precondition failed: run() refused before it loaded the configuration; stderr %q", out)
	}
	for _, attr := range []string{"password", "fallback_scan", "scan_floor", "encoder", "output_lifecycle", "max_scan_entries"} {
		if !strings.Contains(out, attr) {
			t.Errorf("the startup line omits %q, so the effective configuration is not observable; stderr %q", attr, out)
		}
	}
}
