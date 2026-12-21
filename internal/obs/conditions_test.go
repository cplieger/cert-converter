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
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx/capture"
)

func TestCodesAreValid(t *testing.T) {
	if err := codes.Validate(); err != nil {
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
	if !slices.Equal(flags, codes.Names()) {
		t.Errorf("the record's condition fields are %v, want the codes %v in order", flags, codes.Names())
	}
}

// conditionSeries is the served condition family by code; a series with another id
// than its code serves is left out.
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

// cutCondition reads a condition series key as its code when its id is the one
// that code serves: none for a flag, the /output folder's for data_reach_wide.
func cutCondition(key string) (string, bool) {
	rest, ok := strings.CutPrefix(key, "cert_converter_condition{code=")
	if !ok {
		return "", false
	}
	code, id, ok := strings.Cut(rest, "}{id=")
	want := ""
	if code == codeDataReachWide {
		want = outputReachID
	}
	return code, ok && id == want+"}"
}

func checkedConditions(t *testing.T, r *Reporter) map[string]time.Time {
	t.Helper()
	active, configured, err := r.conditions(t.Context())
	if want := map[string][]string{"path": {outputReachID}}; err != nil || !maps.EqualFunc(configured, want, slices.Equal) {
		t.Fatalf("conditions = configured %v, error %v; want %v, nil", configured, err, want)
	}
	since := map[string]time.Time{}
	for _, c := range active {
		if err := codes.Check(c); err != nil {
			t.Error(err)
		}
		since[c.Code] = c.Since
	}
	return since
}

// Serial: it swaps slog.Default().
func TestConditionsKeepWhenEachBegan(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	paris := time.FixedZone("CET", 3600)
	start := time.Date(2027, 1, 2, 10, 0, 0, 0, paris)
	now := start
	pinClock(t, &now)
	reg := measure.NewRegistry("cert_converter")
	reporter := newReporter(reg, time.Hour)
	reg.MustRegister(conditionCollector(codes, reporter.conditions))

	if got := checkedConditions(t, reporter); len(got) != 0 {
		t.Errorf("before any scan conditions = %v, want none", got)
	}
	zero := map[string]float64{}
	for _, code := range codes.Names() {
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
				codeNoSources:       start.Add(time.Minute).UTC(),
				codeCleanupDegraded: start.Add(time.Minute).UTC(),
			},
		},
		{
			name: "one clears", at: 2 * time.Minute,
			result: process.ScanResult{NoSources: true},
			want:   map[string]time.Time{codeNoSources: start.Add(time.Minute).UTC()},
		},
		{
			name: "it comes back", at: 3 * time.Minute,
			result: process.ScanResult{NoSources: true, CleanupDegraded: true},
			want: map[string]time.Time{
				codeNoSources:       start.Add(time.Minute).UTC(),
				codeCleanupDegraded: start.Add(3 * time.Minute).UTC(),
			},
		},
	}
	for _, step := range steps {
		now = start.Add(step.at)
		reporter.Report(t.Context(), &Scan{Result: step.result})
		got := checkedConditions(t, reporter)
		if !maps.Equal(got, step.want) {
			t.Errorf("%s: conditions began at %v, want %v", step.name, got, step.want)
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

// Serial: it swaps slog.Default().
func TestEveryConditionPassesCheck(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	reporter := newReporter(measure.NewRegistry("cert_converter"), time.Hour)
	reporter.Report(t.Context(), &Scan{Result: process.ScanResult{
		NoSources: true, AllExcluded: true, OrphanRemovalDisabled: true, PreviousLayoutRetained: true, CleanupDegraded: true,
		OutputReach: &filesafe.Reach{Kind: filesafe.ReachUnproven},
	}})
	if got := checkedConditions(t, reporter); len(got) != len(codes) {
		t.Errorf("with every flag raised conditions holds %d codes, want %d", len(got), len(codes))
	}
}

// Serial: it swaps slog.Default().
func TestConditionCollectorKeepsTheLastGoodRunOnAFailedRead(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	var fail bool
	read := func(context.Context) ([]health.Condition, map[string][]string, error) {
		if fail {
			return nil, nil, errors.New("read failed")
		}
		return []health.Condition{{Code: codeAllExcluded, Level: health.LevelWarning, Since: time.Unix(1_800_000_000, 0).UTC()}},
			map[string][]string{"path": {outputReachID}}, nil
	}
	reg := measure.NewRegistry("cert_converter")
	reg.MustRegister(conditionCollector(codes, read))
	first := conditionSeries(t, reg)
	if first[codeAllExcluded] != 1 || len(first) != len(codes) {
		t.Fatalf("the family serves %v, want every code with all_excluded at 1", first)
	}
	fail = true
	if got := conditionSeries(t, reg); !maps.Equal(got, first) {
		t.Errorf("after a failed read the family serves %v, want the last good run %v", got, first)
	}
}
