package process

import (
	"context"
	"errors"
	"log/slog"
	"testing"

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
// report, the stop's error, and no record of the scan in logs.
func requireStopped(t *testing.T, logs *capture.Recorder) func(*ScanResult, error) {
	t.Helper()
	return func(res *ScanResult, err error) {
		t.Helper()
		if res != nil || !errors.Is(err, context.Canceled) {
			t.Fatalf("Run = (%+v, %v), want no report and the stop's error", res, err)
		}
		if msgs := logs.Messages(); len(msgs) != 0 {
			t.Errorf("a stopped scan logged %q, want nothing", msgs)
		}
	}
}
