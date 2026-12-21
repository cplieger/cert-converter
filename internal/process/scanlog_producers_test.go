package process

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cplieger/go/filesafe"
	"github.com/cplieger/go/slogx/capture"
)

// spentStore returns a store over dir whose scan log has already dropped
// detail, so only a record its producer routes past the budget is held.
func spentStore(t *testing.T, dir string) (*store, *scanLog, *capture.Recorder) {
	t.Helper()
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	held.log.Info("detail", "path", strings.Repeat("x", detailBudget))
	if held.dropped != 1 {
		t.Fatalf("the setup record was not dropped: dropped = %d", held.dropped)
	}
	out := newOutputStore(t, dir)
	out.log, out.keep, out.audit = held.log, held.keep, held.audit
	return out, held, logs
}

// TestScanLog_scan_wide_records_survive_a_spent_budget pins each producer of a
// record about the whole scan, which a later scan does not repeat: once the
// detail budget is spent, the record is still published, once, before the
// dropped-detail summary.
func TestScanLog_scan_wide_records_survive_a_spent_budget(t *testing.T) {
	durable := false
	var reach *filesafe.Reach
	stubWriteReach(t, &reach, &durable)
	dir := t.TempDir()
	for _, name := range []string{"a.pfx", "b.pfx", "c.pfx"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("pfx"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out, held, logs := spentStore(t, dir)

	out.logSweepOutcome(filesafe.SweepResult{Failed: 1, Unreadable: 1}, errors.New("walk failed"))
	out.logOrphanWalkOutcome(1, 1)
	out.maxEntries = 1
	out.readFoundReaches(t.Context())

	s := newVerdictScanner(t.TempDir(), dir, Options{})
	s.claims = map[string]stemClaim{"site": {Members: []string{"site.crt"}}}
	s.persistClaims(t.Context(), out)
	if s.claimsPersisted == nil {
		t.Fatal("persistClaims wrote no ownership record")
	}
	sw := &scanWalk{log: held.log, keep: held.keep, expected: map[string]struct{}{}}
	sw.reach.enterDir(".")
	s.reportVerdict(&ScanResult{Ignored: 1}, out, sw, nil)

	held.publish()
	for _, msg := range []string{
		"stale temp cleanup failed",
		"some stale output temps could not be inspected or removed",
		"some output paths could not be inspected during stale temp cleanup",
		"some output paths could not be read while looking for orphans; " + reapDisabledPhrase,
		"output tree contains symlinks; " + reapDisabledPhrase,
		"the reach walk of /output stopped; files it did not reach keep their readings",
		notDurableMsg,
		"PFX/P12 files were ignored because bundle input is not enabled",
	} {
		if n := logs.CountExact(msg); n != 1 {
			t.Errorf("published %q %d times, want once past the spent budget", msg, n)
		}
	}
	msgs := logs.Messages()
	if got := msgs[len(msgs)-1]; got != detailDroppedMsg {
		t.Errorf("the last record is %q, want the dropped-detail summary", got)
	}
}
