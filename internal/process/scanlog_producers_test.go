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

// scanWideMsgs are the records produceScanWide makes, each about the whole scan.
var scanWideMsgs = []string{
	"stale temp cleanup failed",
	"some stale output temps could not be inspected or removed",
	"some output paths could not be inspected during stale temp cleanup",
	"some output paths could not be read while looking for orphans; " + reapDisabledPhrase,
	"output tree contains symlinks; " + reapDisabledPhrase,
	"the reach walk of /output stopped; files it did not reach keep their readings",
	notDurableMsg,
	"PFX/P12 files were ignored because bundle input is not enabled",
}

// produceScanWide runs each producer of a scan-wide record on a store whose scan
// log has already dropped detail, and writes one PFX and one PEM artifact whose
// folder cannot be flushed. It returns the scan log and the process handler's
// records.
func produceScanWide(t *testing.T) (*scanLog, *capture.Recorder) {
	t.Helper()
	durable := false
	var reach *filesafe.Reach
	stubWriteReach(t, &reach, &durable)
	dir := t.TempDir()
	for _, name := range []string{"a.pfx", "b.pfx", "c.pfx"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("pfx"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	held.log.Info("detail", "path", strings.Repeat("x", detailBudget))
	if held.dropped != 1 {
		t.Fatalf("the setup record was not dropped: dropped = %d", held.dropped)
	}
	out := newOutputStore(t, dir)
	out.log, out.keep, out.audit = held.log, held.keep, held.audit

	out.logSweepOutcome(filesafe.SweepResult{Failed: 1, Unreadable: 1}, errors.New("walk failed"))
	out.logOrphanWalkOutcome(1, 1)
	if err := out.write(t.Context(), "site.pfx", []byte("pfx")); err != nil {
		t.Fatal(err)
	}
	if err := out.writePEM(t.Context(), "site.pem", []byte("pem")); err != nil {
		t.Fatal(err)
	}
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
	if n := logs.Len(); n != 0 {
		t.Fatalf("the process handler took %d records before the scan's end, want none", n)
	}
	return held, logs
}

// TestScanLog_scan_wide_records_survive_a_spent_budget pins the producers of the
// sweep, orphan-walk, reach-walk, input-coverage and ledger-write records: past a
// spent detail budget each is published once before the dropped-detail summary,
// while an artifact's per-path not-durable record is dropped.
func TestScanLog_scan_wide_records_survive_a_spent_budget(t *testing.T) {
	held, logs := produceScanWide(t)
	held.publish()
	for _, msg := range scanWideMsgs {
		if n := logs.CountExact(msg); n != 1 {
			t.Errorf("published %q %d times, want once past the spent budget", msg, n)
		}
	}
	if got, _ := logs.AttrValueExact(notDurableMsg, "path"); got != claimsFile {
		t.Errorf("the published not-durable record names %q, want only the ownership record %q", got, claimsFile)
	}
	msgs := logs.Messages()
	if got := msgs[len(msgs)-1]; got != detailDroppedMsg {
		t.Errorf("the last record is %q, want the dropped-detail summary", got)
	}
}

// TestScanLog_a_stopped_scan_logs_no_scan_wide_record pins that the same records
// are kept, not audits: a scan the stop ends logs none of them.
func TestScanLog_a_stopped_scan_logs_no_scan_wide_record(t *testing.T) {
	held, logs := produceScanWide(t)
	held.discard()
	if n := logs.Len(); n != 0 {
		t.Errorf("a stopped scan logged %q, want nothing", logs.Messages())
	}
}
