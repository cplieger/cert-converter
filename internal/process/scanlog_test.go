package process

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"testing"
	"unsafe"

	"github.com/cplieger/go/slogx/capture"
)

// testLog writes to slog.Default() at each call, for a test that builds a store
// or a scan walk by hand and captures the process logger (captureLogs).
var testLog = slog.New(defaultHandler{})

type defaultHandler struct{}

func (defaultHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return slog.Default().Handler().Enabled(ctx, level)
}

func (defaultHandler) Handle(ctx context.Context, r slog.Record) error {
	return slog.Default().Handler().Handle(ctx, r)
}

func (defaultHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return slog.Default().Handler().WithAttrs(attrs)
}

func (defaultHandler) WithGroup(name string) slog.Handler {
	return slog.Default().Handler().WithGroup(name)
}

// requireStopped returns a check of Run's answer for a scan a stop ended: no
// report, the stop's error, no record of the scan in logs, and the scanner's
// reported state as it was when requireStopped was called, before Run.
func requireStopped(t *testing.T, logs *capture.Recorder, s *Scanner) func(*ScanResult, error) {
	t.Helper()
	before := s.saveReport()
	return func(res *ScanResult, err error) {
		t.Helper()
		if res != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = (%+v, %v), want no report and the stop's error", res, err)
		}
		if msgs := logs.Messages(); len(msgs) != 0 {
			t.Errorf("a stopped scan logged %q, want nothing", msgs)
		}
		requireReportUnchanged(t, s, &before)
	}
}

// requireReportUnchanged fails unless s's reported state equals before.
func requireReportUnchanged(t *testing.T, s *Scanner, before *publishedReport) {
	t.Helper()
	if after := s.saveReport(); !reflect.DeepEqual(after, *before) {
		t.Errorf("a scan that published nothing changed the reported state:\n got %+v\nwant %+v", after, *before)
	}
	if len(s.standing.seen) != 0 {
		t.Errorf("a scan that published nothing left %d conditions marked as seen", len(s.standing.seen))
	}
}

// TestScanLog_publish_logs_every_record_in_order_with_its_logger_attrs pins the
// replay of an admitted scan: nothing reaches the process handler before
// publish, then every record does, in the order it was made, with the attributes
// of the logger that made it.
func TestScanLog_publish_logs_every_record_in_order_with_its_logger_attrs(t *testing.T) {
	t.Parallel()
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	held.log.With("from", "walk").Info("one")
	held.audit.Warn("two")
	held.log.Debug("three")
	if n := logs.Len(); n != 0 {
		t.Fatalf("the process handler took %d records before publish, want none", n)
	}
	held.publish()
	if got, want := logs.Messages(), []string{"one", "two", "three"}; !slices.Equal(got, want) {
		t.Errorf("publish logged %q, want %q", got, want)
	}
	if !logs.HasAttr("one", "from", "walk") {
		t.Error("publish dropped the attribute of the logger that made the record")
	}
}

// TestScanLog_discard_logs_only_the_audits pins a stopped scan's log: the audits,
// in order, and no other record at any level.
func TestScanLog_discard_logs_only_the_audits(t *testing.T) {
	t.Parallel()
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	held.log.Error("detail error", attrCondition, condConversionFailed)
	held.audit.Warn("first audit")
	held.log.Info(standingClearedMsg, attrCondition, condUnreadablePaths)
	held.audit.Info("second audit")
	held.discard()
	if got, want := logs.Messages(), []string{"first audit", "second audit"}; !slices.Equal(got, want) {
		t.Errorf("discard logged %q, want %q", got, want)
	}
}

// TestScanLog_holds_no_record_the_process_would_not_log pins the level check: a
// record below the process handler's level is never held, so LOG_LEVEL=info
// spends no memory on Debug detail.
func TestScanLog_holds_no_record_the_process_would_not_log(t *testing.T) {
	t.Parallel()
	held := newScanLog(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelInfo}))
	held.log.Debug("debug detail")
	held.audit.Debug("debug audit")
	held.log.Info("info detail")
	if n := len(held.records); n != 1 {
		t.Errorf("held %d records, want only the Info one", n)
	}
}

// TestScanLog_budget_keeps_conditions_and_audits_and_counts_the_rest pins the
// detail budget: once it is spent, detail records are dropped and counted in one
// summary after the scan's records, while a standing condition's record and an
// audit are always held. A condition that still holds logs at Debug and is detail.
func TestScanLog_budget_keeps_conditions_and_audits_and_counts_the_rest(t *testing.T) {
	t.Parallel()
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	big := strings.Repeat("x", 64<<10)
	kept := 0
	for held.dropped == 0 && kept <= detailBudget/len(big) {
		held.log.Info("detail", "path", big)
		kept++
	}
	kept--
	held.log.Debug("still holds", attrCondition, condUnreadablePath, "path", big)
	held.log.Warn("onset", attrCondition, condUnreadablePath, "path", big)
	held.audit.Warn(reapAuditMsg)
	held.publish()
	msgs := logs.Messages()
	if n := logs.CountExact("detail"); n != kept {
		t.Errorf("published %d detail records, want the %d held under the budget", n, kept)
	}
	if logs.CountExact("still holds") != 0 || logs.CountExact("onset") != 1 || logs.CountExact(reapAuditMsg) != 1 {
		t.Errorf("published %d records %q..., want the onset and the audit past the budget and no Debug repeat", len(msgs), msgs[len(msgs)-3:])
	}
	if got := msgs[len(msgs)-1]; got != detailDroppedMsg {
		t.Errorf("the last record is %q, want the dropped-detail summary", got)
	}
	if got, _ := logs.AttrValueExact(detailDroppedMsg, "dropped"); got != "2" {
		t.Errorf("the summary counts %s dropped records, want 2", got)
	}
}

// TestHeldRecordBytes_covers_the_struct pins the fixed size the budget charges
// per record against the struct it holds.
func TestHeldRecordBytes_covers_the_struct(t *testing.T) {
	t.Parallel()
	if size := unsafe.Sizeof(heldRecord{}); size > heldRecordBytes {
		t.Errorf("a heldRecord is %d bytes, more than the %d the budget charges", size, heldRecordBytes)
	}
}
