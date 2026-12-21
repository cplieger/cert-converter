package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/watch"
	"github.com/cplieger/go/apptest/alertrules"
	"github.com/cplieger/go/slogx"
	"github.com/cplieger/go/slogx/capture"
)

const logqlRules = "alerts/logql.yaml"

// loggedLines returns the lines fn writes through slog's default logger,
// rendered by the handler run installs.
func loggedLines(t *testing.T, fn func()) []string {
	t.Helper()
	var buf bytes.Buffer
	handler, _ := slogx.NewHandler(slogx.Options{Output: &buf})
	capture.SwapDefault(t, slog.New(handler))
	fn()
	return outputLines(buf.String())
}

func outputLines(out string) []string {
	var lines []string
	for line := range strings.Lines(out) {
		lines = append(lines, strings.TrimSuffix(line, "\n"))
	}
	return lines
}

// refusalOutputs is run's stderr for each refusal it exits 1 on: an invalid
// setting, a missing volume, a link at /output and a METRICS_LISTEN_ADDR it
// cannot bind.
func refusalOutputs(t *testing.T) map[string]string {
	t.Helper()
	return map[string]string{
		"invalid configuration": startupFailureOutput(t),
		"missing volume":        missingVolumeOutput(t),
		"linked output volume":  linkedOutputVolumeOutput(t),
		"metrics bind failure":  bindFailureOutput(t),
	}
}

// oneSided names the alerts that exist in one rule file only, with the alert
// that covers the same problem in the other file.
var oneSided = map[string]string{
	"CertConverterStartupRefused":      "CertConverterDown",
	"CertConverterChangeDetectionDead": "CertConverterDown",
	"CertConverterDown":                "CertConverterScanStalled",
}

// TestLogQLRules holds alerts/logql.yaml to the lines the app writes: the
// end-of-scan record of a complete and of an aborted scan, the line
// reportWatchExit writes before the process exits, and each startup refusal.
// Released makes dropping or renaming a shipped rule a decision written here.
// Serial: it swaps slog.Default(), os.Args and os.Stderr.
func TestLogQLRules(t *testing.T) {
	_, reporter := newMetrics(0)
	lines := loggedLines(t, func() {
		reporter.Report(t.Context(), &obs.Scan{Healthy: true, Result: process.ScanResult{Total: 1, Converted: 1}})
		reporter.Report(t.Context(), &obs.Scan{Result: process.ScanResult{Outcome: process.OutcomeAborted}, Err: errors.New("open input root")})
	})
	exit := loggedLines(t, func() {
		reportWatchExit(t.Context(), &watch.LostError{Cause: "the fsnotify events channel closed"})
	})
	if len(exit) != 1 {
		t.Errorf("reportWatchExit logged %q, want one line", exit)
	}
	lines = append(lines, exit...)
	for _, out := range refusalOutputs(t) {
		lines = append(lines, outputLines(out)...)
	}
	// The log rules filter no code label, so Codes stays nil and a code filter is refused.
	alertrules.CheckLogQL(t, "alerts", alertrules.LogQL{
		Lines:       lines,
		Alternative: true,
		Unpaired:    oneSided,
		Released: map[string]string{
			"CertConverterConversionFailed":        "",
			"CertConverterOutputNameCollision":     "",
			"CertConverterOutputWriteRefused":      "",
			"CertConverterScanAborted":             "",
			"CertConverterInputTreeTooLarge":       "",
			"CertConverterChangeDetectionDegraded": "",
			"CertConverterInputPathUnreachable":    "",
			"CertConverterNoCertificateSources":    "",
			"CertConverterEverySourceExcluded":     "",
			"CertConverterOutputCleanupDegraded":   "",
			"CertConverterOutputReachWide":         "removed: the files' reach is a warning condition with no shipped alert; on SMB and NFS client mounts it reads unproven for good",
			"CertConverterOrphanRemovalDisabled":   "",
			"CertConverterPreviousLayoutRetained":  "",
			"CertConverterScanStalled":             "",
			"CertConverterChangeDetectionDead":     "",
			"CertConverterStartupRefused":          "",
			"CertConverterNoCertificatePairs":      "CertConverterNoCertificateSources",
		},
	})
}

// TestStartupRefusedMatchesEveryRefusal binds the startup-refusal rule to the
// ERROR line run writes before each refusal it exits 1 on, which CheckLogQL
// does not ask of every line.
// Serial: it swaps slog.Default(), os.Args and os.Stderr.
func TestStartupRefusedMatchesEveryRefusal(t *testing.T) {
	for name, out := range refusalOutputs(t) {
		var refusal string
		for line := range strings.Lines(out) {
			if strings.Contains(line, "level=ERROR") {
				refusal = strings.TrimSuffix(line, "\n")
			}
		}
		if refusal == "" {
			t.Errorf("%s: run wrote no ERROR line; stderr %q", name, out)
			continue
		}
		if !alertrules.Matches(t, logqlRules, "CertConverterStartupRefused", refusal) {
			t.Errorf("%s: no pipeline of CertConverterStartupRefused selects the refusal %q", name, refusal)
		}
	}
}
