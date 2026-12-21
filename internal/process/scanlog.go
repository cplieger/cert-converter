package process

import (
	"context"
	"log/slog"
)

// scanLog holds one scan's log records until Run decides whether the scan is
// published. An admitted scan's records go to the process handler in the order
// they were made (publish). A scan a stop ended logs only its audits, the
// records of removals it completed (discard). A kept record, an audit and a
// record that reports a standing condition's onset, change or clear are always
// held; any other record is detail, held until the detail first overflows
// detailBudget bytes.
type scanLog struct {
	// next is the process handler at the scan's start.
	next slog.Handler
	// log makes the scan's detail, keep its scan-wide and one-shot records, and
	// audit its audits.
	log, keep, audit *slog.Logger
	records          []heldRecord
	// detail is the estimated size of the detail records held, and dropped
	// counts the detail records the budget turned away.
	detail  int
	dropped int
}

// heldRecord is one record and the handler it goes to, which carries the
// attributes and groups of the logger that made it.
type heldRecord struct {
	handler slog.Handler
	record  slog.Record
	kind    recordKind
}

// recordKind is what the budget and a stop do with a record.
type recordKind uint8

const (
	recordDetail recordKind = iota
	recordKept
	recordAudit
)

// detailBudget bounds the detail one scan holds, so a large or noisy tree, or
// LOG_LEVEL=debug, cannot grow a scan's memory with every record it makes.
const detailBudget = 8 << 20

// heldRecordBytes is a held record's fixed size: a slog.Record with its inline
// attributes, its handler and its kind (TestHeldRecordBytes_covers_the_struct).
// attrBytes is one attribute past the inline ones.
const (
	heldRecordBytes = 400
	attrBytes       = 48
	inlineAttrs     = 5
)

// detailDroppedMsg is the summary of the detail records a scan's budget turned
// away, logged after the scan's other records and before `scan complete`.
const detailDroppedMsg = "this scan logged more detail than one scan holds; the rest of its per-path records were dropped"

// detailDroppedRemediation is the operator action for detailDroppedMsg.
const detailDroppedRemediation = "the scan's counts, its standing conditions and its removals are all logged; to read every per-path record, set LOG_LEVEL=info if it is debug, or scan a smaller /input tree"

func newScanLog(next slog.Handler) *scanLog {
	l := &scanLog{next: next}
	l.log = slog.New(&scanHandler{held: l, next: next})
	l.keep = slog.New(&scanHandler{held: l, next: next, kind: recordKept})
	l.audit = slog.New(&scanHandler{held: l, next: next, kind: recordAudit})
	return l
}

// scanHandler holds every record its logger makes in the scan's log. It asks
// the process handler whether a level is enabled, so a record the process would
// not log is never held.
type scanHandler struct {
	held *scanLog
	next slog.Handler
	kind recordKind
}

func (h *scanHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

//nolint:gocritic // slog.Handler takes the record by value.
func (h *scanHandler) Handle(_ context.Context, r slog.Record) error {
	h.held.hold(&heldRecord{handler: h.next, record: r.Clone(), kind: h.kind})
	return nil
}

func (h *scanHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &scanHandler{held: h.held, next: h.next.WithAttrs(attrs), kind: h.kind}
}

func (h *scanHandler) WithGroup(name string) slog.Handler {
	return &scanHandler{held: h.held, next: h.next.WithGroup(name), kind: h.kind}
}

func (l *scanLog) hold(rec *heldRecord) {
	if rec.kind == recordDetail && !standingRecord(&rec.record) {
		size := recordBytes(&rec.record)
		// Once one record is dropped every later one is, so the detail kept is
		// the scan's first records.
		if l.dropped > 0 || l.detail+size > detailBudget {
			l.dropped++
			return
		}
		l.detail += size
	}
	l.records = append(l.records, *rec)
}

// standingRecord reports whether r reports a standing condition's onset, change
// or clear: such a record names its condition (attrCondition), and a condition
// that still holds logs at Debug (standing.reportPath).
func standingRecord(r *slog.Record) bool {
	if r.Level <= slog.LevelDebug {
		return false
	}
	named := false
	r.Attrs(func(a slog.Attr) bool {
		named = a.Key == attrCondition
		return !named
	})
	return named
}

// recordBytes estimates the memory r holds: its fixed size, its message, and
// each attribute's key and string value.
func recordBytes(r *slog.Record) int {
	n := heldRecordBytes + len(r.Message) + max(r.NumAttrs()-inlineAttrs, 0)*attrBytes
	r.Attrs(func(a slog.Attr) bool {
		n += len(a.Key)
		if a.Value.Kind() == slog.KindString {
			n += len(a.Value.String())
		}
		return true
	})
	return n
}

// publish logs every held record in order, then the summary of the detail the
// budget dropped.
func (l *scanLog) publish() {
	records := l.records
	l.records = nil
	for i := range records {
		_ = records[i].handler.Handle(context.Background(), records[i].record)
	}
	if l.dropped > 0 {
		slog.New(l.next).Warn(detailDroppedMsg, "dropped", l.dropped, "budget_bytes", detailBudget,
			"remediation", detailDroppedRemediation)
	}
}

// discard logs only the held audits, in order, and forgets the other records.
func (l *scanLog) discard() {
	records := l.records
	l.records = nil
	for i := range records {
		if records[i].kind == recordAudit {
			_ = records[i].handler.Handle(context.Background(), records[i].record)
		}
	}
}
