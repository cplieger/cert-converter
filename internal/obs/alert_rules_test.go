package obs

import (
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/VictoriaMetrics/metricsql"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/apptest/alertrules"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx/capture"
)

const promqlRules = "../../alerts/promql.yaml"

// servedScan serves a series of every family, the per-source ones included,
// so CheckPromQL checks the value of every matcher a rule puts on one, and
// raises two conditions, so the family serves 1s as well as 0s.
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
		// The kit calls Read only while it gathers, after Build set reporter.
		Read: func(ctx context.Context) ([]health.Condition, map[string][]string, error) {
			return reporter.conditions(ctx)
		},
		Codes: codes,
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

// TestPromQLRulesMatchPlainValueLists refuses a positive =~ in a shipped rule
// unless it is a plain list of literal values, which CheckPromQL splits
// completely and checks one by one; it matches some grouped or flagged values
// whole (apptest docs/alert-rules.md, check 2). It refuses != and !~ too,
// which CheckPromQL passes while any other served value remains.
func TestPromQLRulesMatchPlainValueLists(t *testing.T) {
	for _, r := range alertrules.Load(t, promqlRules) {
		e, err := metricsql.Parse(r.Expr)
		if err != nil {
			t.Fatalf("%s does not parse: %v", r.Alert, err)
		}
		metricsql.VisitAll(e, func(x metricsql.Expr) {
			m, ok := x.(*metricsql.MetricExpr)
			if !ok {
				return
			}
			for _, g := range m.LabelFilterss {
				for _, f := range g {
					switch {
					case f.IsNegative:
						t.Errorf("%s excludes %s values with %q; select the values to keep with = or a =~ list, which CheckPromQL checks", r.Alert, f.Label, f.Value)
					case f.IsRegexp && !isValueList(f.Value):
						t.Errorf("%s matches %s=~%q; write it as a plain list of values (a|b|c), which CheckPromQL checks one by one", r.Alert, f.Label, f.Value)
					}
				}
			}
		})
	}
}

// isValueList reports whether every |-piece of v is a non-empty literal.
func isValueList(v string) bool {
	return !slices.ContainsFunc(strings.Split(v, "|"), func(p string) bool { return p == "" || regexp.QuoteMeta(p) != p })
}
