package process

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"slices"
	"syscall"
	"time"

	"github.com/cplieger/cert-converter/internal/convert"
	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/outputpolicy"
	"github.com/cplieger/cert-converter/internal/scanbudget"
	"github.com/cplieger/go/filesafe"
)

// Output file and directory modes.
const (
	outputFileMode = mounts.ArtifactMode
	outputDirMode  = 0o750
)

// outputPermRemediation is the shared remediation hint for /output permission and
// inspection WARNs.
const outputPermRemediation = "check /output ownership and permissions for the UID in user:"

// store owns every touch of the output tree.
type store struct {
	root *os.Root
	// standing carries the standing conditions across scans; nil reports every
	// finding as new.
	standing *standing
	// reach is the reach reading of every file this app wrote or found in /output,
	// carried across scans.
	reach *fileReaches
	// reached is every file whose reach this scan read or wrote.
	reached map[string]struct{}
	// reachComplete reports that this scan's reach walk listed every folder of
	// /output (readFoundReaches).
	reachComplete bool
	// written is every artifact this scan wrote, whose mtime dates this scan.
	written map[string]struct{}
	// maxEntries is this store's per-walk entry budget for the OUTPUT tree, injected
	// from Options.MaxScanEntries exactly as scanWalk's is for /input.
	maxEntries int
	// reapDisabled, otherLayoutKept and unmatched are this scan's reconciliation
	// verdicts, set beside the WARN that reports each one so the record cannot
	// drift from it.
	unmatched       int
	reapDisabled    bool
	otherLayoutKept bool
	// formats scopes the own-shape predicate: only artifacts the CONFIGURED
	// formats produce are enumerated as orphan candidates, so a format switched
	// off leaves its old artifacts untouched.
	formats outputpolicy.Formats
}

// writeFileInRoot is store.write's confined atomic write, indirected through a
// package var: the failure that decides a HEALTH outcome cannot be staged in a temp
// directory.
var writeFileInRoot = filesafe.WriteFileInRoot

// write publishes a PKCS#12 artifact under the bundle read/write ceiling.
func (s *store) write(ctx context.Context, rel string, data []byte) writeRefusal {
	return s.writeBounded(ctx, rel, data, maxPFXSize)
}

// writePEM publishes one PEM artifact under the expansion-aware PEM ceiling.
func (s *store) writePEM(ctx context.Context, rel string, data []byte) writeRefusal {
	return s.writeBounded(ctx, rel, data, convert.MaxPEMOutputBytes)
}

// writeBounded puts data at rel atomically, creating its parent directory, and
// takes the written file's reach as rel's reading. Every touch goes through the
// confined root and a PINNED parent, so a symlink under /output cannot redirect
// the write outside the mount or to another name. A write that fails once ctx,
// the process's stop signal, has ended carries the stop, so it reads as a
// shutdown and never as a conversion failure.
func (s *store) writeBounded(ctx context.Context, rel string, data []byte, maxBytes int64) writeRefusal {
	if dir := path.Dir(rel); dir != "." {
		if err := s.root.MkdirAll(dir, outputDirMode); err != nil {
			cause := classifyWriteErrno(err)
			if cause == refusalTransient {
				cause = refusalOutputLayout
			}
			return refuseWrite(cause, "write output: create output directory for %q: %w", rel, stopped(ctx, err))
		}
	}
	parent, base, err := filesafe.OpenParentInRoot(s.root, rel)
	if err != nil {
		return refuseWrite(classifyPinRefusal(err),
			"write output: pin output directory for %q: %w", rel, stopped(ctx, err))
	}
	defer func() { _ = parent.Close() }()
	res, err := writeFileInRoot(ctx, parent, base, data,
		filesafe.WithMode(outputFileMode),
		filesafe.WithMaxBytes(maxBytes),
		mounts.Quiet(),
	)
	if err != nil {
		// A failed rename can still have published the file, so the reach walk
		// reads it again.
		delete(s.reached, rel)
		return refuseWrite(classifyWriteErrno(err), "write output: %w", stopped(ctx, err))
	}
	if s.written == nil {
		s.written = make(map[string]struct{})
	}
	s.written[rel] = struct{}{}
	s.reached = setAdd(s.reached, rel)
	s.reach.set(rel, res.Reach)
	if !res.Durable && ctx.Err() == nil {
		slog.Warn(notDurableMsg, "path", logtext.Path(rel), "remediation", notDurableRemediation)
	}
	return nil
}

// notDurableMsg is the WARN for a write whose folder could not be flushed.
const notDurableMsg = "a file was written to /output but its folder could not be flushed, so it may not survive a power loss"

// notDurableRemediation is the operator action for notDurableMsg.
const notDurableRemediation = "check the filesystem backing /output; the next write of this file flushes its folder again"

// stopped is err joined with ctx's stop once ctx has ended, so IsShutdown reads
// a failure that overlapped the stop as the stop, which wins.
func stopped(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil {
		return errors.Join(ctxErr, err)
	}
	return err
}

// --- Stale-temp sweep (store-owned) ---

// staleTempAge is the age past which a filesafe temp is considered orphaned by
// an interrupted write rather than staged by one still in flight.
const staleTempAge = time.Hour

// sweepStaleTemps removes atomic-write temp files orphaned by an interrupted
// write, then narrates the outcome. swept is false when shutdown cut the sweep
// short, which proves nothing either way.
func (s *store) sweepStaleTemps(ctx context.Context) (degraded, swept bool) {
	res, walkErr := filesafe.CleanupStaleTempsInRoot(ctx, s.root, staleTempAge, filesafe.WithRecursive(true))
	return s.logSweepOutcome(res, walkErr), walkErr == nil || !IsShutdown(walkErr)
}

// logSweepOutcome emits the end-of-sweep logs: the walk error, the reclaimed-orphan
// count, temps that could not be inspected or removed, and output sub-paths the
// sweep could not enter. It reports whether any of them leaves temps behind.
func (s *store) logSweepOutcome(res filesafe.SweepResult, walkErr error) (degraded bool) {
	logDir := logtext.Path(s.root.Name())
	if walkErr != nil {
		if IsShutdown(walkErr) {
			slog.Debug("stale temp cleanup cancelled during shutdown", "dir", logDir, "error", logtext.Path(walkErr.Error()))
		} else {
			degraded = true
			slog.Warn("stale temp cleanup failed", "dir", logDir, "error", logtext.Path(walkErr.Error()),
				"remediation", outputPermRemediation)
		}
	}
	if res.Removed > 0 {
		// A reclaimed orphan is evidence of an earlier interrupted write, so it
		// belongs at the default level rather than only under LOG_LEVEL=debug.
		slog.Info("reaped stale temp files", "dir", logDir, "count", res.Removed)
	}
	if res.Failed > 0 {
		degraded = true
		slog.Warn("some stale output temps could not be inspected or removed", "dir", logDir,
			"count", res.Failed, "remediation", outputPermRemediation)
	}
	if res.Unreadable > 0 {
		degraded = true
		slog.Warn("some output paths could not be inspected during stale temp cleanup",
			"dir", logDir, "count", res.Unreadable, "remediation", outputPermRemediation)
	}
	return degraded
}

// --- Output-derived currency ---

// maxPFXSize bounds a prior PKCS#12 artifact the store decodes.
const maxPFXSize = convert.MaxBundleBytes

// contentState is what one prior-artifact inspection resolves: what this app
// KNOWS about the bytes already at the output path.
type contentState int

const (
	// contentUnresolved is the zero value and is deliberately NOT an outcome: inspect
	// returns it only alongside an error (a shutdown), where the caller returns before any
	// outcome is derived.
	contentUnresolved contentState = iota
	// contentVerifiedCurrent: the bytes on disk were compared and ARE the
	// artifact these inputs produce.
	contentVerifiedCurrent
	// contentVerifiedStale: this app established that the output path does not
	// hold a usable copy of the artifact these inputs produce — it holds nothing,
	// a non-regular occupant, or bytes that differ from the wanted output.
	contentVerifiedStale
	// contentUnverified: nobody compared the bytes.
	contentUnverified
)

// upToDate reports whether the output path needs no write: the bytes on disk
// already carry the wanted artifact.
func (c contentState) upToDate() bool {
	return c == contentVerifiedCurrent
}

// artifactNotProvenWrong reports whether a failed rewrite leaves the operator
// with an artifact this app has no evidence against: one it could not read.
func (c contentState) artifactNotProvenWrong() bool {
	return c == contentUnverified
}

// inspect resolves what this app knows about the output at rel, by READING it rather
// than by remembering what was written: the state of its content.
func (s *store) inspect(ctx context.Context, rel string, want convert.Analysis,
	wantEncoder convert.EncoderType, password string,
) (contentState, error) {
	// Pin rel's parent ONCE and address the bundle by basename through that pin
	// for the open below.
	parent, base, err := filesafe.OpenParentInRoot(s.root, rel)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, filesafe.ErrRaced):
		s.artifactGone(rel)
		return contentVerifiedStale, nil
	case err != nil:
		// A pin this app cannot obtain degrades the same way a stat failure
		// does, rather than failing the pair; the remediation is the pin
		// cause's own.
		slog.Warn(priorPinRefusedMsg,
			"path", logtext.Path(rel), "error", logtext.Path(err.Error()),
			"remediation", classifyPinRefusal(err).remediation())
		return contentUnverified, nil
	}
	defer func() { _ = parent.Close() }()

	f, fi, content, opened := s.openPrior(ctx, parent, base, rel, "cannot stat prior pfx; regenerating")
	if !opened {
		return content, nil
	}
	defer func() { _ = f.Close() }()

	if fi.Size() > maxPFXSize {
		slog.Warn("prior pfx exceeds the readable bound; regenerating",
			"path", logtext.Path(rel), "size", fi.Size(), "limit", maxPFXSize)
		return contentUnverified, nil
	}

	prior, err := readBoundedFile(ctx, f, maxPFXSize)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return contentUnresolved, fmt.Errorf("read prior pfx: %w", errors.Join(ctxErr, err))
		}
		// The file is open, so a failed read says nothing about what the path
		// holds: nothing was compared.
		slog.Warn("cannot read prior pfx; regenerating",
			"path", logtext.Path(rel), "error", logtext.Path(err.Error()),
			"remediation", outputPermRemediation)
		return contentUnverified, nil
	}

	// CheckCurrency owns the mandatory preflight -> profile -> decode -> content
	// order; this layer only maps its typed outcome to output-tree policy.
	res := want.CheckCurrency(prior, password, wantEncoder)
	return contentFromCurrency(ctx, rel, res, wantEncoder)
}

// contentFromCurrency turns a convert.Currency outcome into a content fact: what each
// outcome means about the bytes on disk, with its own diagnostic.
func contentFromCurrency(ctx context.Context, rel string, res convert.Currency,
	wantEncoder convert.EncoderType,
) (contentState, error) {
	// Shutdown wins before every verdict arm below: it is state-independent.
	if err := ctx.Err(); err != nil {
		return contentUnresolved, fmt.Errorf("inspect prior pfx: %w", err)
	}
	switch res.Reason {
	case convert.CurrencyPreflightFailed:
		// The preflight refused to look: key-derivation counts outside the
		// spendable-CPU bound mean nothing about these bytes was compared.
		slog.Debug("prior pfx failed preflight; regenerating", "path", logtext.Path(rel), "error", logtext.Path(res.Err.Error()))
		return contentUnverified, nil
	case convert.CurrencyForeign:
		slog.Debug("prior pfx was not written by this app; regenerating", "path", logtext.Path(rel), "error", logtext.Path(res.Err.Error()))
		return contentVerifiedStale, nil
	case convert.CurrencyProfileMismatch:
		// A deliberate PFX_ENCODER change.
		slog.Info("prior pfx uses a different encoder profile; regenerating",
			"path", logtext.Path(rel), "found", string(res.Profile), "configured", string(wantEncoder))
		return contentVerifiedStale, nil
	case convert.CurrencyDecodeFailed:
		slog.Debug("prior pfx did not decode; regenerating", "path", logtext.Path(rel), "error", logtext.Path(res.Err.Error()))
		return contentVerifiedStale, nil
	case convert.CurrencyMatch:
		return contentVerifiedCurrent, nil
	case convert.CurrencyContentMismatch:
		return contentVerifiedStale, nil
	default:
		slog.Warn("prior pfx currency verdict is not one this app maps; regenerating",
			"path", logtext.Path(rel), "reason", string(res.Reason))
		return contentUnverified, nil
	}
}

// inspectRaw resolves what this app knows about a byte-exact artifact at rel (the
// PEM format's outputs): whether the bytes on disk are already want. The
// scaffolding mirrors inspect — the same pinned parent, the same lstat arms, the
// same bounded read — with a byte comparison where the PFX path decodes.
func (s *store) inspectRaw(ctx context.Context, rel string, want []byte) (contentState, error) {
	parent, base, err := filesafe.OpenParentInRoot(s.root, rel)
	switch {
	case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, filesafe.ErrRaced):
		s.artifactGone(rel)
		return contentVerifiedStale, nil
	case err != nil:
		slog.Warn("cannot pin the output directory of a prior output; regenerating",
			"path", logtext.Path(rel), "error", logtext.Path(err.Error()),
			"remediation", classifyPinRefusal(err).remediation())
		return contentUnverified, nil
	}
	defer func() { _ = parent.Close() }()

	f, fi, content, opened := s.openPrior(ctx, parent, base, rel, "cannot stat prior output; regenerating")
	if !opened {
		return content, nil
	}
	defer func() { _ = f.Close() }()

	if fi.Size() != int64(len(want)) {
		return contentVerifiedStale, nil
	}
	prior, err := readBoundedFile(ctx, f, convert.MaxPEMOutputBytes)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return contentUnresolved, fmt.Errorf("read prior output: %w", errors.Join(ctxErr, err))
		}
		slog.Warn("cannot read prior output; regenerating",
			"path", logtext.Path(rel), "error", logtext.Path(err.Error()),
			"remediation", outputPermRemediation)
		return contentUnverified, nil
	}
	if !bytes.Equal(prior, want) {
		return contentVerifiedStale, nil
	}
	return contentVerifiedCurrent, nil
}

// openPrior opens the prior artifact base in parent, the pinned folder of rel,
// without following a link, and takes its reach as rel's reading (readReach).
// opened is false when there is no regular file to read, with what that
// resolves about rel's content: a missing name, a link or another kind of object
// is no usable prior artifact, and an open refused for another cause, a name
// replaced during the lookup included, is unverified, reported under failedMsg
// unless ctx, the process's stop signal, has ended.
func (s *store) openPrior(ctx context.Context, parent *os.Root, base, rel, failedMsg string) (f *os.File, fi os.FileInfo, content contentState, opened bool) {
	f, fi, err := filesafe.OpenRegularInRootNoFollow(parent, base)
	switch {
	case err == nil:
		s.readReach(rel, f)
		return f, fi, contentUnresolved, true
	case errors.Is(err, filesafe.ErrRaced):
		// Checked first: a raced lookup can also match fs.ErrNotExist, and it
		// shows nothing about the file, so its reading stays.
	case errors.Is(err, fs.ErrNotExist):
		s.artifactGone(rel)
		return nil, nil, contentVerifiedStale, false
	case errors.Is(err, filesafe.ErrSymlinkTarget), errors.Is(err, filesafe.ErrNotRegular):
		s.artifactGone(rel)
		// A symlink must never be followed here, or unrelated content could
		// satisfy the check.
		mode := fs.ModeSymlink
		if notRegular, ok := errors.AsType[*filesafe.NotRegularError](err); ok {
			mode = notRegular.Mode
		}
		slog.Warn("prior output path is not a regular file; regenerating",
			"path", logtext.Path(rel), "mode", mode.String(),
			"remediation", "remove whatever occupies the output path; this app writes only regular files there")
		return nil, nil, contentVerifiedStale, false
	}
	if ctx.Err() == nil {
		slog.Warn(failedMsg,
			"path", logtext.Path(rel), "error", logtext.Path(err.Error()),
			"remediation", outputPermRemediation)
	}
	return nil, nil, contentUnverified, false
}

// readReach takes the reach of the file f, open on rel, as rel's reading. A file
// the app's user does not own is not this app's file: someone with write access
// to its folder replaced it, so it gets no reading, and its content is still
// judged as untrusted input. A check that fails keeps the reading rel had, and
// reads unproven when it had none.
func (s *store) readReach(rel string, f *os.File) {
	s.reached = setAdd(s.reached, rel)
	reach, err := checkDataFile(f)
	switch {
	case errors.Is(err, filesafe.ErrNotOwned):
		s.reach.drop(rel)
		slog.Debug("an /output file is not owned by this app's user, so its reach is not reported",
			"path", logtext.Path(rel))
	case err != nil:
		if !s.reach.has(rel) {
			s.reach.set(rel, &filesafe.Reach{Kind: filesafe.ReachUnproven})
		}
		slog.Debug("the reach of an /output file could not be read", "path", logtext.Path(rel), "error", logtext.Path(err.Error()))
	default:
		s.reach.set(rel, reach)
	}
}

// outputPinRemediation is the operator action behind every /output LAYOUT refusal
// (refusalOutputLayout).
const outputPinRemediation = "remove whatever occupies the /output directory path named in the error (this app publishes only through real directories), mount the real output directory instead of linking to it, and check /output for paths replaced while the scan was running"

// priorPinRefusedMsg is the WARN for a prior bundle whose own output directory could not
// be pinned, as distinct from one that could not be stat-ed through the pin: the two
// /output conditions carry different repairs, so they are different records.
const priorPinRefusedMsg = "cannot pin the output directory of a prior pfx; regenerating"

// outputVolumeRemediation is the remediation for a write the VOLUME refused rather than
// ownership: this app may write /output, but the filesystem will not take the bytes.
const outputVolumeRemediation = "check /output for free space, a quota and a read-only mount"

// outputTransientRemediation is the operator action behind a refusal whose own site could
// not attribute it to ownership, to the output tree's layout or to the volume
// (refusalTransient): a raw filesystem I/O error, a symlink planted at the output name, or
// a bundle the write cap refused.
const outputTransientRemediation = outputPermRemediation +
	", and that no symlink is planted at the output path"

// artifactGone drops rel's reach reading: no file of this app's is at rel any
// more.
func (s *store) artifactGone(rel string) {
	s.reach.drop(rel)
}

// holdsDir reports whether /output may hold a directory at rel: one is there, or
// the answer is unknown.
func (s *store) holdsDir(rel string) bool {
	fi, err := s.root.Lstat(rel)
	if err != nil {
		return !errors.Is(err, fs.ErrNotExist)
	}
	return fi.IsDir()
}

// newestArtifact returns the newest modification time among the regular files at
// artifacts this scan did not write, and the zero time when none of them is one.
// A symlink is skipped, as inspect never follows one.
func (s *store) newestArtifact(artifacts []string) time.Time {
	var newest time.Time
	for _, rel := range artifacts {
		if _, now := s.written[rel]; now {
			continue
		}
		fi, err := s.root.Lstat(rel)
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				slog.Debug("cannot read an output artifact's modification time", "path", logtext.Path(rel), "error", logtext.Path(err.Error()))
			}
			continue
		}
		if fi.Mode().IsRegular() && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	return newest
}

// readFoundReaches reads the reach of every file of this app's shape in /output,
// of any format, and of the flat ownership record, that this scan neither wrote
// nor read: a file no source reaches this scan, an orphan kept by the lifecycle
// or the output of a source that failed, is still a file this app wrote. A walk
// that listed the whole tree also drops the reading of every file it did not
// find. It logs at DEBUG only: the reconcile's own walk reports an output tree
// it cannot read.
func (s *store) readFoundReaches(ctx context.Context) {
	found, complete := s.findOwnFiles(ctx)
	// The record is looked up by its name whatever the walk reached.
	found[claimsFile] = struct{}{}
	for _, rel := range slices.Sorted(maps.Keys(found)) {
		if _, done := s.reached[rel]; done {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		s.readFoundReach(rel)
	}
	s.reachComplete = complete && ctx.Err() == nil
	if s.reachComplete {
		s.reach.keepOnly(func(rel string) bool {
			_, ok := found[rel]
			return ok
		})
	}
}

// findOwnFiles lists the regular files of this app's shape in /output and the
// ownership record, under the entry budget; complete reports that the walk
// listed every folder.
func (s *store) findOwnFiles(ctx context.Context) (found map[string]struct{}, complete bool) {
	budget := scanbudget.NewCounter(s.maxEntries)
	every := outputpolicy.Formats{PFX: true, PEM: true}
	found = make(map[string]struct{})
	complete = true
	err := filesafe.WalkDirInRoot(ctx, s.root, func(rel string, d fs.DirEntry, err error) error {
		switch {
		case err != nil && rel == ".":
			return err
		case err != nil:
			// A folder that vanished or failed may hold files that moved: no
			// absence is shown.
			complete = false
			return nil
		case !budget.Charge():
			return errOutputBudgetExceeded
		case d.Type().IsRegular() && layout.IsOutputShape(rel, every):
			found[rel] = struct{}{}
		}
		return nil
	})
	if err != nil {
		slog.Debug("the reach walk of /output stopped; files it did not reach keep their readings",
			"error", logtext.Path(err.Error()))
		complete = false
	}
	return found, complete
}

// readFoundReach opens the file at rel through its pinned folder without
// following a link and takes its reach. A name the pinned folder shows gone
// drops its reading; any other failure, a folder that could not be pinned
// included, keeps it.
func (s *store) readFoundReach(rel string) {
	parent, base, err := filesafe.OpenParentInRoot(s.root, rel)
	if err != nil {
		slog.Debug("the folder of an /output file could not be pinned", "path", logtext.Path(rel), "error", logtext.Path(err.Error()))
		return
	}
	defer func() { _ = parent.Close() }()
	f, _, err := filesafe.OpenRegularInRootNoFollow(parent, base)
	switch {
	case err == nil:
		defer func() { _ = f.Close() }()
		s.readReach(rel, f)
	case errors.Is(err, fs.ErrNotExist) && !errors.Is(err, filesafe.ErrRaced):
		s.artifactGone(rel)
	default:
		slog.Debug("the reach of an /output file could not be read", "path", logtext.Path(rel), "error", logtext.Path(err.Error()))
	}
}

// setAdd adds key to set, making the set when it is nil.
func setAdd(set map[string]struct{}, key string) map[string]struct{} {
	if set == nil {
		set = make(map[string]struct{})
	}
	set[key] = struct{}{}
	return set
}

// writeRefusalCause names WHAT refused an /output write, as the site that refused it
// diagnosed it.
type writeRefusalCause int

const (
	// The zero value is deliberately NOT a cause, like statusUnset and
	// contentUnresolved, and nothing produces it.
	_ writeRefusalCause = iota
	// refusalOwnership: the filesystem refused the operation for a permission reason
	// (EACCES / EPERM).
	refusalOwnership
	// refusalOutputLayout: the SHAPE of the operator's output tree will not take
	// this artifact at this path — a symlinked output tree, a component that is
	// not a directory, a non-directory occupant of a mirrored output directory,
	// or a component another writer replaced mid-descent. A restart re-reads the
	// same layout.
	refusalOutputLayout
	// refusalVolume: the volume will not take the bytes (EROFS / ENOSPC / EDQUOT).
	refusalVolume
	// refusalTransient: the write failed for something that is NOT a steady-state
	// condition of the operator's volume — a transient I/O error, an artifact
	// above maxPFXSize, or a symlink at the output name.
	refusalTransient

	// refusalCauseCount is the enum's LENGTH, not a cause.
	//deadset:ignore DS1102 -- Sentinel the exhaustive cause test iterates up to, so a newly added cause cannot go uncharacterised.
	refusalCauseCount
)

// restartCanClear reports whether a container restart could plausibly clear this refusal.
func (c writeRefusalCause) restartCanClear() bool {
	return c == refusalTransient
}

// remediation names the operator action that clears this refusal.
func (c writeRefusalCause) remediation() string {
	switch c {
	case refusalOutputLayout:
		return outputPinRemediation
	case refusalVolume:
		return outputVolumeRemediation
	case refusalTransient:
		return outputTransientRemediation
	default:
		// refusalOwnership, plus the zero value, which nothing produces — and any
		// cause added later.
		return outputPermRemediation
	}
}

// writeRefusal is the error store.write returns when it refuses to publish an
// artifact: the diagnosis and its classification, minted together at the point
// of refusal so the two cannot drift apart.
type writeRefusal interface {
	error
	// cause is what refused, as the refusing site diagnosed it.
	cause() writeRefusalCause
}

// classifiedWriteError is the only implementation of writeRefusal.
type classifiedWriteError struct {
	err          error
	refusalCause writeRefusalCause
}

func (r classifiedWriteError) Error() string { return r.err.Error() }

// Unwrap keeps errors.Is/As working THROUGH the refusal, so the wrapped diagnosis an
// operator reads and the errno a test seam injects both stay reachable.
func (r classifiedWriteError) Unwrap() error { return r.err }

func (r classifiedWriteError) cause() writeRefusalCause { return r.refusalCause }

// refuseWrite mints store.write's refusal.
func refuseWrite(cause writeRefusalCause, format string, args ...any) writeRefusal {
	return classifiedWriteError{err: fmt.Errorf(format, args...), refusalCause: cause}
}

// classifyWriteErrno is how a refusal site that hands back a RAW filesystem error states
// its own verdict: the errno classes of the bounded atomic write, plus the residual
// errnos of the directory creation.
func classifyWriteErrno(err error) writeRefusalCause {
	switch {
	// fs.ErrPermission covers both EPERM and EACCES: filesafe's confined write
	// returns an *fs.PathError wrapping a syscall.Errno, and Errno.Is maps both
	// onto fs.ErrPermission (and only those, of the ones reachable here).
	case errors.Is(err, fs.ErrPermission):
		return refusalOwnership
	case errors.Is(err, syscall.EROFS), errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return refusalVolume
	default:
		return refusalTransient
	}
}

// classifyPinRefusal is how the two sites that pin an /output parent state their own
// verdict: a component the process may not traverse is the operator's ownership to
// fix, while everything else the pinned descent refuses is the output tree's shape.
func classifyPinRefusal(err error) writeRefusalCause {
	if errors.Is(err, fs.ErrPermission) {
		return refusalOwnership
	}
	return refusalOutputLayout
}

// checkDataFile reads the reach of a file this app found in the output tree.
var checkDataFile = filesafe.CheckDataFile

// readBoundedFile reads an artifact this app opened in the output tree under the
// caller's format-specific ceiling.
var readBoundedFile = filesafe.ReadBoundedFile

// --- Output lifecycle: the /output half ---

// listOutputs lists every path under the store matching the app's OWN output shape, as
// root-relative paths in walk order, plus whether this walk saw the tree completely
// enough for a deletion decision to rest on it.
func (s *store) listOutputs(ctx context.Context) (found []string, safe bool, err error) {
	walk := outputWalk{budget: scanbudget.NewCounter(s.maxEntries), formats: s.formats}
	if err := filesafe.WalkDirInRoot(ctx, s.root, func(rel string, d fs.DirEntry, err error) error {
		return walk.visit(ctx, rel, d, err)
	}); err != nil {
		// The entry-budget stop's per-path counts are observations rather than
		// casualties: every path this walk was handed, it classified normally.
		if errors.Is(err, errOutputBudgetExceeded) {
			s.logOrphanWalkOutcome(walk.unreadable, walk.symlinked)
		}
		return nil, false, fmt.Errorf("walk output tree: %w", err)
	}
	s.logOrphanWalkOutcome(walk.unreadable, walk.symlinked)
	return walk.found, walk.unreadable == 0 && walk.symlinked == 0, nil
}

// errOutputBudgetExceeded marks an output walk the entry budget stopped.
var errOutputBudgetExceeded = errors.New("output tree exceeds the per-scan entry budget")

// outputBudgetMsg is the operator-facing half of that abort.
const outputBudgetMsg = reapDisabledPhrase + ": the /output tree holds more entries than one output walk will enumerate, so no output can be proven orphaned; health is unaffected"

// outputBudgetRemediation is that WARN's operator action, naming both ways out and the cost
// of the second exactly as scanbudget.InputRemediation does for /input.
const outputBudgetRemediation = "check that /output is mounted at the generated-artifact directory and holds nothing else; if the tree is legitimately this large, raise MAX_SCAN_ENTRIES and the container's memory limit together, because one walk's memory grows with the total length of the paths it enumerates and not only with their number"

// outputWalk is listOutputs' visitor state: the candidate list plus the two
// deletion-safety counters that derive the verdict.
type outputWalk struct {
	found      []string
	unreadable int
	symlinked  int
	// formats scopes which names are this app's own output shape.
	formats outputpolicy.Formats
	// budget is this walk's entry ceiling and its charge counter, on the same
	// scanbudget.Counter every walk in this app uses.
	budget scanbudget.Counter
}

// visit is listOutputs' walk callback: one entry, one verdict.
func (w *outputWalk) visit(ctx context.Context, rel string, d fs.DirEntry, err error) error {
	// Same per-entry cancellation contract the input walk and the stale-temp
	// sweep use: this walk runs on the shutdown path, driven synchronously from
	// the watcher's onChange callback.
	if ctxErr := ctx.Err(); ctxErr != nil {
		return ctxErr
	}
	if err != nil {
		if rel == "." {
			return err
		}
		if errors.Is(err, fs.ErrNotExist) {
			slog.Debug("skipping output path that vanished during the orphan walk",
				"path", logtext.Path(rel), "error", logtext.Path(err.Error()))
			return nil
		}
		slog.Debug("skipping unreadable output path while looking for orphans", "path", logtext.Path(rel), "error", logtext.Path(err.Error()))
		w.unreadable++
		return nil
	}
	// Charged once per enumerated path, before any classification, so the budget
	// bounds retained state: /output is a mounted tree a co-writer can fill with
	// cheap zero-length artifact names.
	if !w.budget.Charge() {
		return fmt.Errorf("%w: stopped at %d entries (%s)", errOutputBudgetExceeded, w.budget.Count(), rel)
	}
	if d.Type()&fs.ModeSymlink != 0 {
		slog.Debug("output tree contains a symlink; "+reapDisabledPhrase, "path", logtext.Path(rel))
		w.symlinked++
		return nil
	}
	if d.IsDir() {
		// The folders below /output are part of the delivered tree: their access
		// is the operator's, and this walk judges only what it may delete.
		return nil
	}
	if !layout.IsOutputShape(rel, w.formats) {
		return nil
	}
	w.found = append(w.found, rel)
	return nil
}

// logOrphanWalkOutcome emits the orphan walk's single aggregate Warn.
func (s *store) logOrphanWalkOutcome(unreadable, symlinked int) {
	logDir := logtext.Path(s.root.Name())
	if unreadable > 0 || symlinked > 0 {
		s.reapDisabled = true
	}
	if unreadable > 0 {
		slog.Warn("some output paths could not be read while looking for orphans; "+reapDisabledPhrase,
			"dir", logDir, "count", unreadable,
			"remediation", outputPermRemediation)
	}
	if symlinked > 0 {
		slog.Warn("output tree contains symlinks; "+reapDisabledPhrase,
			"dir", logDir, "count", symlinked,
			"remediation", "remove symlinks from /output, or mount the real output directory instead of linking to it")
	}
}

// pinRedirectedMsg is the WARN for a candidate whose own output directory could not be
// pinned to the physical directory the orphan walk classified: a component that is a
// symlink or not a directory at all, or one that changed identity while it was being
// opened.
const pinRedirectedMsg = "could not pin the output directory of an orphaned artifact; leaving it in place"

// reapAttempt is what one confirmed candidate's removal resolved.
type reapAttempt int

const (
	reapAttemptRefused reapAttempt = iota
	reapAttemptVanished
	reapAttemptRemoved
)

// removalRefusedMsg is the once-per-scan record for confirmed orphans this app was refused
// permission to unlink.
const removalRefusedMsg = "some orphaned output artifacts could not be removed; /output is not reconciling with /input"

// removeOrphan re-checks one confirmed orphan and unlinks it through a PINNED parent
// root, reporting how the attempt resolved (see reapAttempt).
func (s *store) removeOrphan(rel string) reapAttempt {
	// One sanitized rendering for every record this attempt can emit; `rel`
	// itself stays raw for the pin and the unlink below.
	logRel := logtext.Path(rel)
	parent, base, err := filesafe.OpenParentInRoot(s.root, rel)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			slog.Debug("orphaned output vanished before removal", "path", logRel)
			return reapAttemptVanished
		}
		slog.Warn(pinRedirectedMsg, "path", logRel, "error", logtext.Path(err.Error()),
			"remediation", outputPinRemediation)
		return reapAttemptRefused
	}
	defer func() { _ = parent.Close() }()
	// The walk classified this entry up to reapDeferral ago; only a REGULAR
	// file is an artifact this app wrote.
	fi, statErr := parent.Lstat(base)
	switch {
	case errors.Is(statErr, fs.ErrNotExist):
		slog.Debug("orphaned output vanished before removal", "path", logRel)
		return reapAttemptVanished
	case statErr != nil:
		slog.Warn("could not re-check an orphaned output before removing it; leaving it in place",
			"path", logRel, "error", logtext.Path(statErr.Error()), "remediation", outputPermRemediation)
		return reapAttemptRefused
	case !fi.Mode().IsRegular():
		slog.Warn("orphaned output path is not a regular file; leaving it in place",
			"path", logRel, "mode", fi.Mode().String(),
			"remediation", "remove whatever occupies the output path by hand; this app deletes only the regular files it writes")
		return reapAttemptRefused
	}
	if err := parent.Remove(base); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			slog.Debug("orphaned output vanished before removal", "path", logRel)
			return reapAttemptVanished
		}
		slog.Warn("could not remove orphaned output", "path", logRel, "error", logtext.Path(err.Error()),
			"remediation", outputPermRemediation)
		return reapAttemptRefused
	}
	s.artifactGone(rel)
	slog.Debug("removed orphaned output artifact", "path", logRel)
	return reapAttemptRemoved
}
