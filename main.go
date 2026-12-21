// Package main watches PEM and PFX certificate sources and keeps the configured
// PEM/PFX output formats current.
package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/cplieger/cert-converter/internal/config"
	"github.com/cplieger/cert-converter/internal/layout"
	"github.com/cplieger/cert-converter/internal/logtext"
	"github.com/cplieger/cert-converter/internal/mounts"
	"github.com/cplieger/cert-converter/internal/obs"
	"github.com/cplieger/cert-converter/internal/process"
	"github.com/cplieger/cert-converter/internal/scancadence"
	"github.com/cplieger/cert-converter/internal/watch"
	"github.com/cplieger/go/health/v2"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/measure/v3"
	"github.com/cplieger/go/slogx"
)

// Fixed container paths — configured via volume mounts, not env vars.
const (
	certsRootDir = "/input"
	outputDir    = "/output"
)

// watchDebounce is the debounce window for the watcher.
const watchDebounce = 2 * time.Second

// healthyAfterScan reports whether a completed scan should keep the container
// healthy: no conversion failed, and no output name is contested between two
// inputs (a collision converts nothing for that name until the operator
// resolves it, which no restart does — but a stale artifact a consumer keeps
// reading is exactly what the unhealthy state exists to surface).
func healthyAfterScan(r *process.ScanResult) bool {
	return r.Failed == 0 && r.Collided == 0
}

// scanAndSetHealth runs one scan, reports its verdict to the record and the
// metrics, and updates the health verdict. It reports whether the scan
// finished, a scan stopped at the entry budget included, and false when
// shutdown interrupted it or it aborted at the scan level. A scan that fails
// once ctx has ended is a shutdown, whatever its error: the stop wins.
func scanAndSetHealth(ctx context.Context, scanner *process.Scanner, reporter *obs.Reporter, st *health.Status, polling bool) bool {
	result, err := scanner.Run(ctx)
	if err != nil && (ctx.Err() != nil || process.IsShutdown(err)) {
		slog.Info("scan interrupted by shutdown", "reason", logtext.Path(err.Error()))
		return false
	}
	healthy := err == nil && healthyAfterScan(&result)
	reporter.Report(ctx, &obs.Scan{Result: result, Err: err, Polling: polling, Healthy: healthy})
	if err != nil {
		slog.Error("processing failed", "error", logtext.Path(err.Error()))
	}
	st.Set(healthy)
	return err == nil
}

// scanCallback is the watcher's on-change callback: every scan reports its
// verdict, and one that finished makes the app ready.
func scanCallback(scanner *process.Scanner, reporter *obs.Reporter, st *health.Status, ready *readiness) func(context.Context, bool) {
	return func(ctx context.Context, polling bool) {
		if scanAndSetHealth(ctx, scanner, reporter, st, polling) {
			ready.scanned.Store(true)
		}
	}
}

// watchCallback is a seam: tests wrap it to hold a real start's scan.
var watchCallback = scanCallback

// --- Metrics ---

// version is the release this binary was built from, stamped by the Dockerfile's
// BUILD_VERSION; an unstamped build reports "dev".
var version = "dev"

// newMetrics builds the registry run serves. The scan deadline's gap is the
// health lease, so CertConverterScanStalled and the stale /healthz check judge
// the same moment.
func newMetrics(fallback time.Duration) (*measure.Registry, *obs.Reporter) {
	return obs.New(version, healthLease(fallback))
}

// startOps binds the ops listener and serves reg's page, healthz and readyz on
// it until ctx ends; wait blocks until the server has shut down. An empty
// METRICS_LISTEN_ADDR opens no listener and checks no ALLOWED_HOSTS entry. The
// only refusal is a METRICS_LISTEN_ADDR that will not bind, and its error is
// ListenOps' text, which httpserver/v3 builds from the setting name and a fixed
// reason; TestRun_ops_refusal_names_the_setting_never_its_value fails if a pin
// bump makes it quote the configured address.
func startOps(ctx context.Context, cfg *config.Config, reg *measure.Registry, healthz, readyz http.Handler) (wait func(), err error) {
	opsCfg := httpserver.OpsConfig{
		Metrics: reg.Handler(),
		Healthz: healthz,
		Readyz:  readyz,
		Setting: "METRICS_LISTEN_ADDR",
		Addr:    cfg.MetricsListenAddr,
	}
	if cfg.MetricsListenAddr != "" {
		hosts := hostPolicy(cfg.AllowedHosts)
		opsCfg.HostPolicy = func() *httpserver.HostPolicy { return hosts }
	}
	ops, err := httpserver.ListenOps(ctx, opsCfg)
	if err != nil {
		return nil, err
	}
	if addr := ops.Addr(); addr != nil {
		slog.Info("serving metrics, healthz and readyz", "address", logtext.Path(addr.String()))
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		// TestStartOps_stopped_listener_names_the_setting_never_its_value pins
		// that this error quotes no configured address.
		if err := httpserver.RunWithOps(ctx, ops); err != nil {
			slog.Error("ops listener stopped", "setting", "METRICS_LISTEN_ADDR", "error", logtext.Path(err.Error()))
		}
	}()
	return func() { <-done }, nil
}

// hostPolicy is the ops listener's Host allowlist, parsed from ALLOWED_HOSTS;
// ListenOps admits a loopback request whatever the policy answers, and its 403
// names ALLOWED_HOSTS. An entry no Host can match is dropped with one WARN
// naming its one-based position, never its text, which can hold a pasted
// credential; the other entries still apply. An unset list, like one left with
// no usable entry, refuses every Host but loopback.
func hostPolicy(entries []string) *httpserver.HostPolicy {
	policy, refused := httpserver.ParseHostSetting("ALLOWED_HOSTS", entries)
	if len(refused.Setting) > 0 {
		positions := make([]int, len(refused.Setting))
		for i, idx := range refused.Setting {
			positions[i] = idx + 1
		}
		slog.Warn("ALLOWED_HOSTS contains entries no Host can match; ignoring them",
			"count", len(positions), "positions", logtext.Positions(positions),
			"remediation", "give each entry as a bare host name or IP address, with no scheme, path or CIDR prefix, such as the compose service name your scraper uses")
	}
	return policy
}

// --- Health ---

// healthLease is how old the last clean scan may grow before the watch loop
// counts as stuck: three effective fallback cadences, the guaranteed refresh
// floor (file events refresh it sooner).
func healthLease(fallback time.Duration) time.Duration {
	return health.Lease{Interval: scancadence.Effective(fallback), Cycles: 3}.Duration()
}

// Reasons /healthz lists. Fixed sentences, because the route answers with no login.
const (
	reasonScanFailed = "the last scan did not finish cleanly, or no scan has finished since the start"
	reasonStuck      = "no scan has finished within three guaranteed recheck cadences, so the watch loop may be stuck"
)

// newHealthz serves st with the lease the health subcommand gives the probe, as
// one check per fault so each names itself.
func newHealthz(st *health.Status, fallback time.Duration) http.Handler {
	return health.CheckHandler(
		health.Check{Signal: st, Reason: reasonScanFailed},
		health.Check{Signal: st.Fresh(healthLease(fallback)), Reason: reasonStuck},
	)
}

// --- Readiness ---

// readiness is /readyz's verdict. The configuration and both volumes are
// checked before the ops listener binds, so what is left to wait on is the
// watcher's first scan that finishes, a budget stop included, which asserts
// /output against /input. A scan that fails a conversion still counts:
// /healthz owns that verdict. A closed shutdown makes it not ready for good,
// and newOpsScope owns when that is; nil never closes.
type readiness struct {
	shutdown <-chan struct{}
	scanned  atomic.Bool
}

// ServeHTTP answers 200 while ready and 503 otherwise, with no body.
func (r *readiness) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if !r.scanned.Load() || r.stopping() {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
}

// newOpsScope returns the context the ops listener serves under, its stop,
// and the readiness it answers. The readiness closes with that context, at
// ctx's end or at stop, so /readyz answers 503 before RunWithOps drains the
// listener on any exit, a watcher lost with no signal included.
func newOpsScope(ctx context.Context) (opsCtx context.Context, stop context.CancelFunc, ready *readiness) {
	opsCtx, stop = context.WithCancel(ctx)
	return opsCtx, stop, &readiness{shutdown: opsCtx.Done()}
}

// stopping reports whether shutdown has closed. Read on each request rather
// than set from a callback, so no probe answered after the signal sees 200.
func (r *readiness) stopping() bool {
	select {
	case <-r.shutdown:
		return true
	default:
		return false
	}
}

// healthMarkerPath is the file the watcher mirrors its verdict to and the health
// subcommand reads.
var healthMarkerPath = health.MarkerPath("cert-converter")

// --- Entrypoint ---

// runProbe is a seam: health.RunProbe exits the process, so tests replace it.
var runProbe = func(path string, maxAge time.Duration) {
	health.RunProbe(path, health.WithMaxAge(maxAge))
}

// requiredVolumes is the ONE statement of this container's mount set: the paths
// the startup guard proves openable, and the same paths the scanner, the watcher
// and the startup line then use.
// verifyVolumes is mounts.Verify, a seam: no test filesystem makes the probe's
// own reach wide.
var verifyVolumes = mounts.Verify

var requiredVolumes = mounts.Paths{
	Input:  certsRootDir,
	Output: outputDir,
}

// Subcommands. watch is the daemon and is what the image's CMD supplies; health
// is the probe the HEALTHCHECK re-invokes.
const (
	healthSubcommand = "health"
	watchSubcommand  = "watch"
)

// usage writes the invocation summary to stderr. Shared by the no-subcommand
// path and the rejection path so the two cannot describe different binaries.
func usage() {
	fmt.Fprintln(os.Stderr, "usage: cert-watcher watch     start the watcher, which is the image's default command")
	fmt.Fprintln(os.Stderr, "       cert-watcher health    probe the health marker")
}

// dispatchArgs routes argv: watch continues to the watcher, health runs the
// probe, and anything else, a bare argv included, is a usage error.
//
// A bare argv is refused because the image's CMD supplies watch, so a bare one
// is a hand run (`docker exec <container> /cert-watcher`) beside a live watcher.
// Starting it would remove that watcher's health marker and run a second
// watcher over the same /input and /output, reaping each other's files.
func dispatchArgs(args []string) int {
	if len(args) <= 1 {
		fmt.Fprintln(os.Stderr, "cert-watcher: no subcommand given")
		usage()
		return exitUsage
	}
	switch {
	case len(args) == 2 && args[1] == watchSubcommand:
		return continueToWatcher
	case len(args) == 2 && args[1] == healthSubcommand:
		runProbe(healthMarkerPath, healthLease(config.FallbackInterval()))
		return continueToWatcher // unreachable in production; runProbe exits
	default:
		// Arguments are named by position, never quoted: a credential pasted into
		// a command line would otherwise land in the container log.
		switch args[1] {
		case healthSubcommand, watchSubcommand:
			fmt.Fprintf(os.Stderr, "cert-watcher: %s takes no arguments; found extra input at %s %s\n",
				args[1], positionNoun(len(args)-2), logtext.Positions(trailingPositions(len(args))))
		default:
			// Names the unrecognized token even when extra operands follow it: the
			// token IS the mistake, and reporting only the operands hides it.
			fmt.Fprintln(os.Stderr, "cert-watcher: argument 1 is not a subcommand")
		}
		usage()
		return exitUsage
	}
}

// trailingPositions returns the one-based positions of every argument after the
// subcommand in an argv of n elements.
func trailingPositions(n int) []int {
	positions := make([]int, 0, n-2)
	for p := 2; p < n; p++ {
		positions = append(positions, p)
	}
	return positions
}

// positionNoun is "position" for one argument and "positions" for more.
func positionNoun(n int) string {
	if n == 1 {
		return "position"
	}
	return "positions"
}

// dispatchArgs sentinels.
const (
	continueToWatcher = -1
	exitUsage         = 2
)

func main() {
	os.Exit(run())
}

// run is the real entrypoint: it returns the process exit code instead of
// calling os.Exit itself, so every deferred cleanup registered here and in
// runWatcher (the signal-context stop, the health drain, the ops listener)
// actually runs on the failure paths too.
func run() int {
	slogx.Setup(slogx.Options{Level: config.LogLevel()})

	if code := dispatchArgs(os.Args); code != continueToWatcher {
		return code
	}

	// Diagnosed only on the watcher path, below the argv dispatch: the health
	// subcommand re-reads LOG_LEVEL on every probe (roughly every 30s under the
	// image's HEALTHCHECK), so warning before dispatchArgs turned a
	// once-per-process-start startup line into one on every healthcheck.
	config.WarnInvalidLogLevel()

	// Caught after the logger and the log-level check and before runWatcher's
	// first start-up step, so a stop during start-up ends the process through
	// runWatcher's shutdown record instead of the signal's default action.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runWatcher(ctx)
}

// runWatcher starts the watcher under ctx, the process's stop signal, and runs
// it until ctx ends: the configuration, the volume check, the scanner, the ops
// listener, then the watch loop. A failed configuration load, the volume check's result and a
// failed bind each yield to an ended ctx once they return: the start ends as a
// shutdown, never a refusal. The stop wins, so a fault that lands in the same
// instant as a stop is reported at the next start if it persists.
func runWatcher(ctx context.Context) int {
	// Built BEFORE the first failure exit: NewStatus removes a marker an earlier
	// run left, so a process that never validated its configuration cannot read
	// healthy.
	st := health.NewStatus(health.WithMarker(healthMarkerPath))
	defer st.BeginDrain()

	cfg, err := config.Load()
	if err != nil {
		if ctx.Err() != nil {
			return shutDown(ctx)
		}
		slog.Error("invalid configuration", "error", logtext.Path(err.Error()))
		return 1
	}
	secretFiles := layout.NewSecretFiles(secretFilesUnder(cfg.SecretFilePaths, requiredVolumes.Input))

	slog.Info("starting cert watcher", slices.Concat(
		[]any{
			// Through the same log-boundary gate every other path attribute in this app
			// uses, so the rule has no exception to remember: one helper for every
			// filesystem-derived attribute, wherever the value came from.
			"input", logtext.Path(requiredVolumes.Input), "output", logtext.Path(requiredVolumes.Output),
			// The whole mount contract is "readable/writable by the UID in user:",
			// and every downstream permission WARN points at that UID without ever
			// naming it.
			"uid", os.Getuid(), "gid", os.Getgid(),
			"password", string(cfg.PasswordStatus),
		},
		// Both cadences, because either alone misreads: fallback_scan is the
		// operator's own rescan interval and reads "disabled" when they switched it
		// off, while scan_floor is the cadence the watcher guarantees regardless —
		// the longest it will go without a full re-assert plus scan, and the value
		// the health probe's staleness deadline is derived from.
		scancadence.CoverageAttrs(cfg.FallbackInterval),
		[]any{
			"encoder", cfg.EncoderName,
			"input_password_configured", cfg.InputPasswordReady,
			"output_formats", strings.Join(cfg.Formats.Names(), ","), "output_layout", string(cfg.Layout),
			"output_lifecycle", string(cfg.Lifecycle), "max_scan_entries", cfg.MaxScanEntries,
			"excluded_input_paths", excludedPathsAttr(cfg.Exclude.Paths(), secretFiles),
		},
	)...)

	// Verify owns the handles it opens: it proves both volumes openable, probes
	// /output for write access through the handle it just proved and returns the
	// probe file's reach, and releases both before returning. It returns its
	// refusals unlogged, so a stop that landed during the check logs none of them.
	probeReach, refusals := verifyVolumes(ctx, requiredVolumes)
	if ctx.Err() != nil {
		return shutDown(ctx)
	}
	if len(refusals) > 0 {
		for _, r := range refusals {
			r.Log()
		}
		return 1
	}

	// Built right after the volume check, so the warning it logs for the probe's
	// reach follows the check's own stop decision.
	scanner := process.New(&process.Options{
		CertsRoot: requiredVolumes.Input,
		OutRoot:   requiredVolumes.Output,
		// A prediction for the files a scan writes, until a scan runs to the end.
		ProbeReach: probeReach,
		Password:   cfg.Password,
		// The input-bundle decode password is its own channel: an operator's PFX
		// sources need not share the password this app embeds in its outputs.
		InputPassword:      cfg.InputPassword,
		InputPasswordReady: cfg.InputPasswordReady,
		Encoder:            cfg.EncoderName,
		Lifecycle:          cfg.Lifecycle,
		Formats:            cfg.Formats,
		FormatsExplicit:    cfg.FormatsExplicit,
		Layout:             cfg.Layout,
		LayoutExplicit:     cfg.LayoutExplicit,
		// Enumerated but never converted; their artifacts stay protected from the
		// orphan reaper, so a mistyped exclusion cannot become a deletion.
		Exclude:     cfg.Exclude,
		SecretFiles: secretFiles,
		// internal/config owns MAX_SCAN_ENTRIES' name, default, ceiling and every
		// diagnostic for a repaired value; internal/process takes the budget as
		// injected state and deliberately does not import internal/config, so this
		// composition root is the only place the two meet.
		MaxScanEntries: cfg.MaxScanEntries,
	})

	opsCtx, stopOps, ready := newOpsScope(ctx)
	drainOnShutdown(ctx, st)

	// Bound before the first scan, so a typo stops the container at once instead
	// of leaving it converting with no page.
	reg, reporter := newMetrics(cfg.FallbackInterval)
	// Before the listener serves, so the first scrape already reads the probe's reach.
	reporter.SeedFileReach(scanner.FileReach())
	waitOps, err := startOps(opsCtx, &cfg, reg, newHealthz(st, cfg.FallbackInterval), ready)
	if err != nil {
		stopOps()
		// ctx decides, not the error: a stop during the bind, httpserver's
		// busy-port retry included, is a shutdown whatever error the bind returned.
		if ctx.Err() != nil {
			return shutDown(ctx)
		}
		slog.Error("cannot start the ops listener; refusing to start",
			"setting", "METRICS_LISTEN_ADDR", "reason", logtext.Path(err.Error()),
			"remediation", "set METRICS_LISTEN_ADDR to a free address such as :9468, or unset it")
		return 1
	}
	defer func() {
		stopOps()
		waitOps()
	}()

	// No scan here: w.Run owns the first scan in both modes and checks ctx before
	// it, so a stop it sees there ends as a shutdown with no first scan.
	w := watch.New(requiredVolumes.Input, watchCallback(scanner, reporter, st, ready),
		watch.WithDebounce(watchDebounce),
		watch.WithFallback(cfg.FallbackInterval),
		watch.WithNextScan(reporter.SetNextScan),
		// Same MAX_SCAN_ENTRIES budget the scanner gets: both walks cross the same
		// /input tree, and watches for directories the scan will never reach can
		// produce no conversion.
		watch.WithMaxEntries(cfg.MaxScanEntries),
		watch.WithSecretFiles(secretFiles))
	return reportWatchExit(ctx, w.Run(ctx))
}

// excludedPathsAttr renders the excluded paths for the startup record, leaving
// out any entry that is a secret file so the record cannot say where one lives.
func excludedPathsAttr(paths []string, secrets layout.SecretFiles) string {
	return logtext.Path(strings.Join(slices.DeleteFunc(paths, secrets.Holds), ","))
}

// secretFilesUnder returns the input-root-relative paths of the secret files
// that sit under inputRoot, the form both walks enumerate. A file configured
// outside /input is never walked, so it is dropped. The literal root and its
// symlink-resolved form are both tried, so a path spelled through either one
// maps to the same root-relative path.
func secretFilesUnder(paths []string, inputRoot string) []string {
	roots := []string{inputRoot}
	if resolved, err := filepath.EvalSymlinks(inputRoot); err == nil {
		roots = append(roots, resolved)
	}
	var rels []string
	for _, p := range paths {
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		rels = append(rels, relsUnder(abs, roots)...)
		if resolved, err := filepath.EvalSymlinks(abs); err == nil {
			rels = append(rels, relsUnder(resolved, roots)...)
		}
	}
	slices.Sort(rels)
	return slices.Compact(rels)
}

// relsUnder returns abs's path relative to each root it sits under.
func relsUnder(abs string, roots []string) []string {
	var rels []string
	for _, root := range roots {
		if rel, err := filepath.Rel(root, abs); err == nil && filepath.IsLocal(rel) {
			rels = append(rels, rel)
		}
	}
	return rels
}

// drainOnShutdown makes the verdict unhealthy for good the moment ctx ends,
// while w.Run still waits out the scan in flight, so that scan cannot report
// healthy after the signal.
func drainOnShutdown(ctx context.Context, st *health.Status) {
	context.AfterFunc(ctx, st.BeginDrain)
}

// reportWatchExit turns the watcher's single exit into the process's exit code,
// and is the SINGLE place the app announces that change detection is dead. An
// exit once ctx has ended is the shutdown, whatever Run returned: the stop wins.
func reportWatchExit(ctx context.Context, runErr error) int {
	if runErr == nil || ctx.Err() != nil {
		return shutDown(ctx)
	}
	// Run reported that change detection ended for a reason other than
	// shutdown: the fsnotify watch is gone and only a restart can recover it.
	attrs := []any{"error", logtext.Path(runErr.Error())}
	var lost *watch.LostError
	if errors.As(runErr, &lost) && lost.Remediation != "" {
		attrs = append(attrs, "remediation", lost.Remediation)
	}
	slog.Error("watcher stopped without a shutdown signal; "+
		"change detection is dead, exiting for a restart", attrs...)
	return 1
}

// shutDown writes the process's one shutdown record, which names what ended ctx
// (the signal NotifyContext received), and returns exit code 0.
func shutDown(ctx context.Context) int {
	slog.Info("shutting down", "reason", context.Cause(ctx))
	return 0
}
