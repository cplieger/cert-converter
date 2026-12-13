package obs

import (
	"context"
	"time"

	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/measure/v3"
)

// The condition codes. Each is also the name of the end-of-scan record field
// that carries its flag, so the log rules and the metric rules read one name.
const (
	codeNoSources              = "no_sources"
	codeAllExcluded            = "all_excluded"
	codeOrphanRemovalDisabled  = "orphan_removal_disabled"
	codePreviousLayoutRetained = "previous_layout_retained"
	codeCleanupDegraded        = "cleanup_degraded"
)

// codes is cert-converter's closed list of condition codes, the one list the
// condition family seeds and the derive tests check against.
var codes = health.Codes{
	{
		Name: codeNoSources, Level: health.LevelWarning,
		Meaning: "A complete scan found no certificate source under /input to convert.",
	},
	{
		Name: codeAllExcluded, Level: health.LevelWarning,
		Meaning: "A complete scan found that INPUT_EXCLUDE_PATHS covers every certificate source under /input.",
	},
	{
		Name: codeOrphanRemovalDisabled, Level: health.LevelWarning,
		Meaning: "The scan could not prove any /output artifact orphaned, so it removed none.",
	},
	{
		Name: codePreviousLayoutRetained, Level: health.LevelWarning,
		Meaning: "A sync scan kept artifacts laid out for the other OUTPUT_LAYOUT.",
	},
	{
		Name: codeCleanupDegraded, Level: health.LevelWarning,
		Meaning: "The latest sweep of stale /output temporary files could not remove or inspect some of them.",
	},
}

// conditionRead is the read the condition family makes at scrape time: the
// active conditions, the configured subjects by code, and an error.
type conditionRead func(context.Context) ([]health.Condition, map[string][]string, error)

// conditionCollector serves the <prefix>_condition{code, id} family from read
// at scrape time, every code in list seeded at 0. A read error serves the
// last good run again. Call it once per registry: its desc belongs to the
// collector it returns.
func conditionCollector(list health.Codes, read conditionRead) *measure.Collector {
	conditionDesc := measure.NewGaugeDesc("condition",
		"1 while the condition with this code and instance id is active, 0 otherwise.",
		measure.UnitNone, []string{"code", "id"}, measure.WithValues("code", list.Names()...))
	return measure.NewCollector(func(ctx context.Context, e *measure.Emitter) error {
		active, configured, err := read(ctx)
		if err != nil {
			return err
		}
		for _, s := range list.Series(active, configured) {
			v := 0.0
			if s.Active {
				v = 1
			}
			e.Emit(conditionDesc, v, s.Code, s.ID)
		}
		return nil
	}, conditionDesc)
}

// conditions derives the conditions the latest reported scan holds, in codes
// order, each since the end of the first scan of its unbroken run in this
// process. Before the first report it returns none. No code has a subject, so
// the configured map is nil, and it never fails.
func (r *Reporter) conditions(context.Context) ([]health.Condition, map[string][]string, error) {
	since := r.began()
	var active []health.Condition
	for _, c := range codes {
		if at, ok := since[c.Name]; ok {
			active = append(active, health.Condition{Code: c.Name, Level: c.Level, Since: at})
		}
	}
	return active, nil, nil
}

// standingSince maps each condition scan reports to when it began: its time in
// prev while prev holds it, else at in UTC with whole seconds. A condition the
// scan does not report leaves the map, so its next report starts a new run.
func standingSince(prev map[string]time.Time, scan *Scan, at time.Time) map[string]time.Time {
	since := make(map[string]time.Time)
	for _, f := range fields {
		if f.series != seriesCondition || f.of(scan) == 0 {
			continue
		}
		if began, ok := prev[f.name]; ok {
			since[f.name] = began
		} else {
			since[f.name] = at.UTC().Truncate(time.Second)
		}
	}
	return since
}

// began is the latest reported scan's conditions by code, nil before the first
// report. The map is never written after it is stored.
func (r *Reporter) began() map[string]time.Time {
	if since := r.since.Load(); since != nil {
		return *since
	}
	return nil
}
