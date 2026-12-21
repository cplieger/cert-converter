package process

import (
	"context"
	"log/slog"
	"os"

	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/cert-converter/internal/mounts"
)

// outputReachMsg is the WARN that reports who besides its owner can reach the
// /output folder, or that this could not be shown.
const outputReachMsg = "the /output folder is not shown owner-only"

// outputReachRemediation is the operator action for outputReachMsg. The reach
// of a data folder is the operator's call, so it states the choice, then the fix.
const outputReachRemediation = "cert-converter keeps running: whether others may reach /output is your call. " +
	"If no other account should, remove the group and other permissions and any access-control entries that " +
	"grant others on the host folder; if that access is intended, this is expected"

// folderReach is mounts.FolderReach, indirected so a test can hand a scan any reach.
var folderReach = mounts.FolderReach

// readOutputReach reads /output's reach through the scan's own handle and reports
// it (reportOutputReach).
func (s *Scanner) readOutputReach(ctx context.Context, root *os.Root) {
	s.outputReach = folderReach(root)
	s.reportOutputReach(ctx)
}

// reportOutputReach reports the latest reading as the standing data_reach_wide
// condition: a WARN when it begins or its reach changes, DEBUG while it holds, and
// the clear record once only the owner can reach the folder.
func (s *Scanner) reportOutputReach(ctx context.Context) {
	key := standingKey{kind: condDataReachWide}
	if s.outputReach == nil {
		s.standing.clear(key)
		return
	}
	reach := s.outputReach.String()
	level := slog.LevelDebug
	if s.standing.reportState(key, 1, reach) {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, outputReachMsg, attrCondition, condDataReachWide,
		"dir", logtext.Path(s.opts.OutRoot), "reach", reach, "remediation", outputReachRemediation)
}
