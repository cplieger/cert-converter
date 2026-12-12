package obs

import (
	"context"
	"errors"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx/capture"
)

func TestCodesAreValid(t *testing.T) {
	if err := Codes.Validate(); err != nil {
		t.Fatal(err)
	}
}

// TestCodesAreTheRecordsConditionFlags fails when a code has no record field
// to raise it, so it would serve 0 forever, or a condition field has no code,
// so Series would drop it.
func TestCodesAreTheRecordsConditionFlags(t *testing.T) {
	var flags []string
	for _, f := range fields {
		if f.series == seriesCondition {
			flags = append(flags, f.name)
		}
	}
	if !slices.Equal(flags, Codes.Names()) {
		t.Errorf("the record's condition fields are %v, want the codes %v in order", flags, Codes.Names())
	}
}

// conditionSeries is the served condition family, keyed as gathered keys it.
func conditionSeries(t *testing.T, reg *measure.Registry) map[string]float64 {
	t.Helper()
	out := map[string]float64{}
	for key, v := range gathered(t, reg) {
		if code, ok := cutCondition(key); ok {
			out[code] = v
		}
	}
	return out
}

func cutCondition(key string) (string, bool) {
	rest, ok := strings.CutPrefix(key, "cert_converter_condition{code=")
	if !ok {
		return "", false
	}
	return strings.CutSuffix(rest, "}{id=}")
}

func checkedConditions(t *testing.T, r *Reporter) map[string]time.Time {
	t.Helper()
	active, configured, err := r.Conditions(t.Context())
	if err != nil || configured != nil {
		t.Fatalf("Conditions = configured %v, error %v; want nil, nil", configured, err)
	}
	since := map[string]time.Time{}
	for _, c := range active {
		if err := Codes.Check(c); err != nil {
			t.Error(err)
		}
		since[c.Code] = c.Since
	}
	return since
}

// TestConditionsKeepWhenEachBegan pins the derive read and the family it
// feeds: nothing active and every code at 0 before the first scan, then each
// condition since the end of the first scan of its unbroken run, in UTC with
// whole seconds, and a run that breaks starts again at its next report.
// Serial: it swaps slog.Default().
func TestConditionsKeepWhenEachBegan(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	paris := time.FixedZone("CET", 3600)
	start := time.Date(2027, 1, 2, 10, 0, 0, 0, paris)
	now := start
	pinClock(t, &now)
	reg := measure.NewRegistry("cert_converter")
	reporter := newReporter(reg, time.Hour)

	if got := checkedConditions(t, reporter); len(got) != 0 {
		t.Errorf("before any scan Conditions = %v, want none", got)
	}
	zero := map[string]float64{}
	for _, code := range Codes.Names() {
		zero[code] = 0
	}
	if got := conditionSeries(t, reg); !maps.Equal(got, zero) {
		t.Errorf("before any scan the family serves %v, want every code at 0 %v", got, zero)
	}

	steps := []struct {
		name   string
		at     time.Duration
		result process.ScanResult
		want   map[string]time.Time
	}{
		{
			name: "both begin", at: time.Minute + 700*time.Millisecond,
			result: process.ScanResult{NoSources: true, CleanupDegraded: true},
			want: map[string]time.Time{
				CodeNoSources:       start.Add(time.Minute).UTC(),
				CodeCleanupDegraded: start.Add(time.Minute).UTC(),
			},
		},
		{
			name: "one clears", at: 2 * time.Minute,
			result: process.ScanResult{NoSources: true},
			want:   map[string]time.Time{CodeNoSources: start.Add(time.Minute).UTC()},
		},
		{
			name: "it comes back", at: 3 * time.Minute,
			result: process.ScanResult{NoSources: true, CleanupDegraded: true},
			want: map[string]time.Time{
				CodeNoSources:       start.Add(time.Minute).UTC(),
				CodeCleanupDegraded: start.Add(3 * time.Minute).UTC(),
			},
		},
	}
	for _, step := range steps {
		now = start.Add(step.at)
		reporter.Report(t.Context(), &Scan{Result: step.result})
		got := checkedConditions(t, reporter)
		if !maps.Equal(got, step.want) {
			t.Errorf("%s: Conditions began at %v, want %v", step.name, got, step.want)
		}
		wantSeries := map[string]float64{}
		for code := range zero {
			if _, on := step.want[code]; on {
				wantSeries[code] = 1
			} else {
				wantSeries[code] = 0
			}
		}
		if served := conditionSeries(t, reg); !maps.Equal(served, wantSeries) {
			t.Errorf("%s: the family serves %v, want %v", step.name, served, wantSeries)
		}
	}
}

// TestEveryConditionPassesCheck raises every flag at once, so each code's
// derived condition goes through Check.
// Serial: it swaps slog.Default().
func TestEveryConditionPassesCheck(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	reporter := newReporter(measure.NewRegistry("cert_converter"), time.Hour)
	reporter.Report(t.Context(), &Scan{Result: process.ScanResult{
		NoSources: true, AllExcluded: true, OrphanRemovalDisabled: true, PreviousLayoutRetained: true, CleanupDegraded: true,
	}})
	if got := checkedConditions(t, reporter); len(got) != len(Codes) {
		t.Errorf("with every flag raised Conditions holds %d codes, want %d", len(got), len(Codes))
	}
}

// TestConditionCollectorKeepsTheLastGoodRunOnAFailedRead pins that a read
// error never resolves an active condition.
func TestConditionCollectorKeepsTheLastGoodRunOnAFailedRead(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	var fail bool
	read := func(context.Context) ([]health.Condition, map[string][]string, error) {
		if fail {
			return nil, nil, errors.New("read failed")
		}
		return []health.Condition{{Code: CodeAllExcluded, Level: health.LevelWarning, Since: time.Unix(1_800_000_000, 0).UTC()}}, nil, nil
	}
	reg := measure.NewRegistry("cert_converter")
	reg.MustRegister(ConditionCollector(Codes, read))
	first := conditionSeries(t, reg)
	if first[CodeAllExcluded] != 1 || len(first) != len(Codes) {
		t.Fatalf("the family serves %v, want every code with all_excluded at 1", first)
	}
	fail = true
	if got := conditionSeries(t, reg); !maps.Equal(got, first) {
		t.Errorf("after a failed read the family serves %v, want the last good run %v", got, first)
	}
}
