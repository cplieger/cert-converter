package obs

import (
	"context"
	"time"

	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/go/filesafe"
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

// outputReachID is the one data_reach_wide instance, the /output folder, and
// outputReachKind its path kind: an export folder, since other services may read
// the converted files from it.
const (
	outputReachID   = "data_dir:output"
	outputReachKind = "export"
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
// start check seeded (SeedOutputReach). data_reach_wide is the one code with a
// subject: its one configured instance is the /output folder, served at 0 while
// it does not hold. It never fails.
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
			cond.ID = outputReachID
			cond.Facts.SetText("path_kind", outputReachKind)
			cond.Facts.SetText("grant", health.Text(run.state))
		}
		active = append(active, cond)
	}
	return active, map[string][]string{health.DataReachWide().Subject: {outputReachID}}, nil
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

// SeedOutputReach holds the start check's reading of /output's reach until the
// first scan reports its own, so the condition family serves it from the first
// scrape. Call it once, before the first Report.
func (r *Reporter) SeedOutputReach(reach *filesafe.Reach) {
	since := standingSince(nil, &Scan{Result: process.ScanResult{OutputReach: reach}}, reportClock())
	r.since.Store(&since)
}

// The grant values of health's data_reach_wide code, in the order its
// documentation (health/docs/conditions.md) gives.
const (
	grantGroup, grantOther                        = "group", "other"
	grantACLUser, grantACLGroup, grantACLEveryone = "acl_user", "acl_group", "acl_everyone"
	grantUnproven                                 = "unproven"
)

// grantOf is data_reach_wide's grant fact for reach: the widest grant beyond the
// owner, group or other by mode bits and acl_user, acl_group or acl_everyone by
// access-control entry, and unproven when filesafe could not show the reach or
// reports classes no grant names. filesafe sets the mode-bit classes only where
// it decoded no list, so classes of both kinds read unproven too. A nil reach,
// which holds no condition, has "".
func grantOf(reach *filesafe.Reach) string {
	if reach == nil {
		return ""
	}
	const (
		mode = filesafe.PrincipalGroupBits | filesafe.PrincipalOtherBits
		list = filesafe.PrincipalNamedUser | filesafe.PrincipalNamedGroup | filesafe.PrincipalOwningGroup | filesafe.PrincipalEveryone
	)
	p := reach.Principals
	switch {
	case reach.Kind == filesafe.ReachUnproven, p == 0, p&^(mode|list) != 0, p&mode != 0 && p&list != 0:
		return grantUnproven
	case p&filesafe.PrincipalOtherBits != 0:
		return grantOther
	case p&filesafe.PrincipalGroupBits != 0:
		return grantGroup
	case p&filesafe.PrincipalEveryone != 0:
		return grantACLEveryone
	case p&(filesafe.PrincipalNamedGroup|filesafe.PrincipalOwningGroup) != 0:
		return grantACLGroup
	}
	return grantACLUser
}

// began is the latest reported scan's condition runs by code, the start check's
// seed before the first report. The map is never written after it is stored.
func (r *Reporter) began() map[string]conditionRun {
	if since := r.since.Load(); since != nil {
		return *since
	}
	return nil
}
