package process

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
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
// publish, then every record does, in the order it was made, with its own time,
// level and source, its attributes in order and the attributes and group of the
// logger that made it.
func TestScanLog_publish_logs_every_record_in_order_with_its_logger_attrs(t *testing.T) {
	t.Parallel()
	logger, logs := capture.New()
	held := newScanLog(logger.Handler())
	at := time.Date(2026, time.December, 21, 15, 0, 0, 0, time.UTC)
	attrs := func(i int) []slog.Attr {
		out := []slog.Attr{slog.Int("n", i), slog.String("s", fmt.Sprint(i))}
		if i == 0 {
			for k := range 5 {
				out = append(out, slog.Bool(fmt.Sprintf("extra%d", k), k%2 == 0))
			}
		}
		return out
	}
	made := []struct {
		log   *slog.Logger
		msg   string
		want  []slog.Attr
		level slog.Level
	}{
		{log: held.log.With("from", "walk"), msg: "one", level: slog.LevelInfo, want: append([]slog.Attr{slog.String("from", "walk")}, attrs(0)...)},
		{log: held.audit, msg: "two", level: slog.LevelWarn, want: attrs(1)},
		{log: held.keep.WithGroup("g"), msg: "three", level: slog.LevelDebug, want: []slog.Attr{{Key: "g", Value: slog.GroupValue(attrs(2)...)}}},
	}
	var pcs [3]uintptr
	if n := runtime.Callers(1, pcs[:]); n != len(pcs) {
		t.Fatalf("runtime.Callers gave %d PCs, want %d", n, len(pcs))
	}
	for i, m := range made {
		r := slog.NewRecord(at.Add(time.Duration(i)*time.Second), m.level, m.msg, pcs[i])
		r.AddAttrs(attrs(i)...)
		if err := m.log.Handler().Handle(t.Context(), r); err != nil {
			t.Fatal(err)
		}
	}
	if n := logs.Len(); n != 0 {
		t.Fatalf("the process handler took %d records before publish, want none", n)
	}
	held.publish()
	got := logs.Records()
	if len(got) != len(made) {
		t.Fatalf("publish logged %q, want %d records", logs.Messages(), len(made))
	}
	for i, r := range got {
		m := made[i]
		if r.Message != m.msg || r.Level != m.level || !r.Time.Equal(at.Add(time.Duration(i)*time.Second)) || r.PC != pcs[i] {
			t.Errorf("record %d = %q %v at %v pc %x, want %q %v at %v pc %x", i, r.Message, r.Level, r.Time, r.PC,
				m.msg, m.level, at.Add(time.Duration(i)*time.Second), pcs[i])
		}
		if got := recordAttrs(&r); !slices.EqualFunc(got, m.want, slog.Attr.Equal) {
			t.Errorf("record %q has attributes %v, want %v", r.Message, got, m.want)
		}
	}
}

// recordAttrs returns r's attributes in order.
func recordAttrs(r *slog.Record) []slog.Attr {
	var out []slog.Attr
	r.Attrs(func(a slog.Attr) bool {
		out = append(out, a)
		return true
	})
	return out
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
// summary after the scan's records, while a standing condition's record, a kept
// record and an audit are always held. A condition that still holds logs at Debug and is detail.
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
	held.keep.Warn(scanBudgetMsg, "path", big)
	held.publish()
	msgs := logs.Messages()
	if n := logs.CountExact("detail"); n != kept {
		t.Errorf("published %d detail records, want the %d held under the budget", n, kept)
	}
	if logs.CountExact("still holds") != 0 || logs.CountExact("onset") != 1 || logs.CountExact(reapAuditMsg) != 1 || logs.CountExact(scanBudgetMsg) != 1 {
		t.Errorf("published %d records %q..., want the onset, the audit and the kept record past the budget and no Debug repeat", len(msgs), msgs[len(msgs)-4:])
	}
	if got := msgs[len(msgs)-1]; got != detailDroppedMsg {
		t.Errorf("the last record is %q, want the dropped-detail summary", got)
	}
	if got, _ := logs.AttrValueExact(detailDroppedMsg, "dropped"); got != "2" {
		t.Errorf("the summary counts %s dropped records, want 2", got)
	}
}

// TestScanLog_the_first_dropped_record_ends_the_detail pins that the detail kept
// is a prefix: a short record after one the budget dropped is dropped too.
func TestScanLog_the_first_dropped_record_ends_the_detail(t *testing.T) {
	t.Parallel()
	held := newScanLog(slog.NewTextHandler(io.Discard, nil))
	held.log.Info("too long", "path", strings.Repeat("x", detailBudget))
	held.log.Info("short")
	if len(held.records) != 0 || held.dropped != 2 {
		t.Errorf("held %d records and dropped %d, want none held and both dropped", len(held.records), held.dropped)
	}
}

// TestScanLog_a_held_record_costs_about_its_estimate measures the heap a held
// kept record retains, the figure docs/monitoring.md gives per affected path, and
// bounds it by the budget's own estimate. Not parallel: it reads the whole heap.
func TestScanLog_a_held_record_costs_about_its_estimate(t *testing.T) {
	const n = 4096
	held := newScanLog(slog.NewTextHandler(io.Discard, nil))
	paths := make([]string, n)
	for i := range paths {
		paths[i] = fmt.Sprintf("certs/issuer-%04d/site.crt", i)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for _, p := range paths {
		held.keep.Warn(unreadablePathsMsg, attrCondition, condUnreadablePath, "path", p, "remediation", inputPermRemediation)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	perRecord := int(int64(after.HeapAlloc)-int64(before.HeapAlloc)) / n
	runtime.KeepAlive(held)
	runtime.KeepAlive(paths)
	if len(held.records) != n {
		t.Fatalf("held %d records, want %d", len(held.records), n)
	}
	estimate := recordBytes(&held.records[0].record)
	t.Logf("one held record: %d bytes retained, estimate %d", perRecord, estimate)
	if perRecord > heldRecordBytes {
		t.Errorf("one held record retains %d bytes, more than the %d-byte fixed charge", perRecord, heldRecordBytes)
	}
	if perRecord > 4*estimate {
		t.Errorf("one held record retains %d bytes, more than 4 times the %d-byte estimate", perRecord, estimate)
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
