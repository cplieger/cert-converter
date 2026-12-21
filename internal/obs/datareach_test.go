package obs

import (
	"log/slog"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx/capture"
)

// TestGrantOf pins the grant fact for every class filesafe reports, alone and
// in the mixes that decide: the widest grant wins, and a reach filesafe could
// not show, an empty set, an unknown class or mode bits beside list entries
// read unproven. Every grant is one data_reach_wide declares.
func TestGrantOf(t *testing.T) {
	dir := func(p filesafe.PrincipalClass) *filesafe.Reach {
		return &filesafe.Reach{Kind: filesafe.ReachDir, Principals: p}
	}
	for _, tc := range []struct {
		reach *filesafe.Reach
		want  string
	}{
		{nil, ""},
		{dir(filesafe.PrincipalGroupBits), "group"},
		{dir(filesafe.PrincipalOtherBits), "other"},
		{dir(filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits), "other"},
		{dir(filesafe.PrincipalNamedUser), "acl_user"},
		{dir(filesafe.PrincipalNamedGroup), "acl_group"},
		{dir(filesafe.PrincipalOwningGroup), "acl_group"},
		{dir(filesafe.PrincipalNamedUser | filesafe.PrincipalOwningGroup), "acl_group"},
		{dir(filesafe.PrincipalEveryone | filesafe.PrincipalNamedGroup), "acl_everyone"},
		{dir(filesafe.PrincipalGroupBits | filesafe.PrincipalOwningGroup), "unproven"},
		{dir(0), "unproven"},
		{dir(0x80), "unproven"},
		{&filesafe.Reach{Kind: filesafe.ReachUnproven, Principals: filesafe.PrincipalGroupBits}, "unproven"},
	} {
		got := grantOf(tc.reach)
		if got != tc.want {
			t.Errorf("grantOf(%v) = %q, want %q", tc.reach, got, tc.want)
		}
		if spec := health.DataReachWide().Facts[1]; got != "" && !slices.Contains(spec.Values, got) {
			t.Errorf("grantOf(%v) = %q, which %s's %s values %v do not hold", tc.reach, got, codeDataReachWide, spec.Name, spec.Values)
		}
	}
}

// reachCondition is the data_reach_wide condition r derives, checked against
// codes, its id and its path kind, and its grant.
func reachCondition(t *testing.T, r *Reporter) (health.Condition, string, bool) {
	t.Helper()
	active, _, _ := r.conditions(t.Context())
	for _, c := range active {
		if c.Code != codeDataReachWide {
			continue
		}
		if err := codes.Check(c); err != nil {
			t.Error(err)
		}
		if kind, _ := c.Facts.Text("path_kind"); c.ID != "data_dir:output" || kind != "export" {
			t.Errorf("data_reach_wide has id %q and path_kind %q, want data_dir:output and export", c.ID, kind)
		}
		grant, _ := c.Facts.Text("grant")
		return c, grant, true
	}
	return health.Condition{}, "", false
}

// TestDataReachWideRunsByGrant pins the /output folder's data_reach_wide: served
// at 0 before the start check's seed, held from the seed on, kept from it by a
// scan in the same grant, restarted by a new grant and cleared by an owner-only
// reading, with the series following each step.
// Serial: it swaps slog.Default() and reportClock.
func TestDataReachWideRunsByGrant(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	start := time.Date(2027, 1, 2, 10, 0, 0, 500, time.UTC)
	now := start
	pinClock(t, &now)
	reg := measure.NewRegistry("cert_converter")
	reporter := newReporter(reg, time.Hour)
	reg.MustRegister(conditionCollector(codes, reporter.conditions))
	group := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalOwningGroup}
	namedGroup := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalNamedGroup}
	other := &filesafe.Reach{Kind: filesafe.ReachDir, Principals: filesafe.PrincipalOtherBits}

	served := func(step string, want float64) {
		t.Helper()
		if got, ok := conditionSeries(t, reg)[codeDataReachWide]; !ok || got != want {
			t.Errorf("%s: data_reach_wide{id=%q} serves %v (present %v), want %v", step, outputReachID, got, ok, want)
		}
	}
	held := func(step, wantGrant string, wantSince time.Time) {
		t.Helper()
		c, grant, ok := reachCondition(t, reporter)
		if !ok || grant != wantGrant || !c.Since.Equal(wantSince) {
			t.Errorf("%s: data_reach_wide held %v, grant %q, since %v; want grant %q since %v", step, ok, grant, c.Since, wantGrant, wantSince)
		}
		served(step, 1)
	}

	served("before the seed", 0)
	reporter.SeedOutputReach(group)
	held("seeded", "acl_group", start.Truncate(time.Second))
	now = start.Add(time.Minute)
	reporter.Report(t.Context(), &Scan{Result: process.ScanResult{OutputReach: namedGroup}})
	held("another reading of the same grant", "acl_group", start.Truncate(time.Second))
	now = start.Add(2 * time.Minute)
	reporter.Report(t.Context(), &Scan{Result: process.ScanResult{OutputReach: other}})
	held("a new grant", "other", start.Add(2*time.Minute).Truncate(time.Second))
	now = start.Add(3 * time.Minute)
	reporter.Report(t.Context(), &Scan{Result: process.ScanResult{}})
	if _, _, ok := reachCondition(t, reporter); ok {
		t.Error("an owner-only reading still holds data_reach_wide")
	}
	served("owner-only", 0)
}

// TestSeedOutputReachOfAnOwnerOnlyFolderHoldsNothing pins that a nil start
// reading seeds no condition.
// Serial: it swaps slog.Default().
func TestSeedOutputReachOfAnOwnerOnlyFolderHoldsNothing(t *testing.T) {
	capture.SwapDefault(t, slog.New(slog.DiscardHandler))
	reporter := newReporter(measure.NewRegistry("cert_converter"), time.Hour)
	reporter.SeedOutputReach(nil)
	if active, _, _ := reporter.conditions(t.Context()); len(active) != 0 {
		t.Errorf("an owner-only start reading seeded %v, want none", active)
	}
}
