package obs

import (
	"context"
	"time"

	"github.com/cplieger/cert-converter/internal/process"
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
	codeDataReachWide          = "data_reach_wide"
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
	health.DataReachWide(),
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
// process in the same state. Before the first report it holds only what the
// start check seeded (SeedFileReach). data_reach_wide is the one code with a
// subject: its one configured instance is the files the app writes in /output,
// served at 0 while it does not hold. It never fails.
func (r *Reporter) conditions(context.Context) ([]health.Condition, map[string][]string, error) {
	since := r.began()
	var active []health.Condition
	for _, c := range codes {
		run, ok := since[c.Name]
		if !ok {
			continue
		}
		cond := health.Condition{Code: c.Name, Level: c.Level, Since: run.at}
		if c.Name == codeDataReachWide {
			cond.ID = process.FileReachID
			cond.Facts.SetText("path_kind", process.FileReachKind)
			cond.Facts.SetText("grant", health.Text(run.state))
		}
		active = append(active, cond)
	}
	return active, map[string][]string{health.DataReachWide().Subject: {process.FileReachID}}, nil
}

// conditionRun is when a held condition began and the state it holds: a grant
// for data_reach_wide, "" for a flag. A new state starts a new run.
type conditionRun struct {
	at    time.Time
	state string
}

// standingSince maps each condition scan reports to its run: prev's while prev
// holds it in the same state, else one beginning at at in UTC with whole
// seconds. A condition the scan does not report leaves the map, so its next
// report starts a new run.
func standingSince(prev map[string]conditionRun, scan *Scan, at time.Time) map[string]conditionRun {
	since := make(map[string]conditionRun)
	for _, f := range fields {
		if f.series != seriesCondition || f.of(scan) == 0 {
			continue
		}
		state := ""
		if f.state != nil {
			state = f.state(scan)
		}
		if run, ok := prev[f.name]; ok && run.state == state {
			since[f.name] = run
		} else {
			since[f.name] = conditionRun{at: at.UTC().Truncate(time.Second), state: state}
		}
	}
	return since
}

// SeedFileReach holds the data_reach_wide instance the start probe's reading
// holds (process.Scanner.FileReach) until the first scan reports its own, so the
// condition family serves it from the first scrape. Call it once, before the
// first Report.
func (r *Reporter) SeedFileReach(reach *process.FileReach) {
	since := standingSince(nil, &Scan{Result: process.ScanResult{FileReach: reach}}, reportClock())
	r.since.Store(&since)
}

// began is the latest reported scan's condition runs by code, the start check's
// seed before the first report. The map is never written after it is stored.
func (r *Reporter) began() map[string]conditionRun {
	if since := r.since.Load(); since != nil {
		return *since
	}
	return nil
}
