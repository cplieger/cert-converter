package obs

import (
	"context"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/apptest/alertrules"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx/capture"
)

// servedScan serves a series of every family, so CheckPromQL checks the value
// of every matcher a rule puts on a label without declared values, such as the
// per-source families' source and outcome. It raises two conditions, so the
// condition family serves 1s as well as 0s.
var servedScan = Scan{Healthy: true, Result: process.ScanResult{
	Total: 1, Converted: 1, CleanupDegraded: true, PreviousLayoutRetained: true,
	Sources: []process.SourceState{{Path: "site/site.pfx", Outcome: process.SourceConverted, LastConverted: time.Unix(1_800_000_000, 0)}},
}}

// TestPromQLRules holds alerts/promql.yaml and its promtool cases to the
// registry New builds, after one reported scan. Released makes dropping or
// renaming a shipped rule a decision written here.
// Serial: it swaps slog.Default().
func TestPromQLRules(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	var reg *measure.Registry
	var reporter *Reporter
	alertrules.CheckPromQL(t, "../../alerts", alertrules.PromQL{
		Build: func(tb testing.TB, read alertrules.ConditionRead) *measure.Registry {
			reg, reporter = newRegistry("test", time.Hour, func(*Reporter) conditionRead { return conditionRead(read) })
			reporter.Report(tb.Context(), &servedScan)
			return reg
		},
		// Read runs from the condition collector Build registers, so reporter is set.
		Read: func(ctx context.Context) ([]health.Condition, map[string][]string, error) {
			return reporter.conditions(ctx)
		},
		Codes: codes,
		NoRule: map[string]string{
			codeDataReachWide: "a warning on the gauge only: no shipped alert, since SMB and NFS client mounts read unproven for good",
		},
		Released: map[string]string{
			"CertConverterDown":                    "",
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
		},
	})
	families, err := reg.Gather(t.Context())
	if err != nil {
		t.Fatalf("Gather = %v", err)
	}
	for _, f := range families {
		if strings.HasPrefix(f.Name, "cert_converter_") && len(f.Samples) == 0 {
			t.Errorf("%s serves no series after servedScan, so CheckPromQL checks no value a rule matches on it", f.Name)
		}
	}
}
