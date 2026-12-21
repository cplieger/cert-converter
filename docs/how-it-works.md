# How cert-converter works

This page describes how cert-converter finds certificates, notices renewals, names its output and reports health. It is for readers who want to know why it behaves as it does, or who are tracing a problem.

## Finding certificates

A scan walks the whole `/input` tree. It pairs each `<name>.crt` with the `<name>.key` beside it, and once an input password is set it also picks up `<name>.pfx` and `<name>.p12` bundles. A `.crt` with no matching `.key` is skipped and reported, not treated as an error. Each input file is read once, and the same bytes feed both the conversion and the change check.

Every path the scan meets gets one verdict. The conversion, the collision check, the counts and the cleanup all read that verdict, so they never disagree about a path.

- A regular file, or a relative symlink to one inside `/input`, is present and is read under the link's own path.
- A missing file, a relative symlink whose target does not exist inside `/input`, or a path through a file is absent, and counts as deleted.
- A relative symlink to a folder inside `/input` is not followed, because the scan reaches that folder under its own path. A path through the link is not an input.
- Anything else is unproven. That covers a symlink that leaves `/input`, loops or cannot be read, and an absolute symlink even when it names a path inside `/input`. It also covers a relative symlink that climbs out of `/input` and back in, and an unreadable file. A folder or other non-regular file at a certificate, key or bundle name is unproven too. An unproven path proves nothing about what lies at or behind it, so every input seen there keeps its claim and its outputs, and cleanup removes nothing that may come from it.

Each PFX output holds the private key, the certificate and the chain of issuing certificates from its source. That source is a PEM pair or a bundle. RSA, ECDSA, Ed25519 and ML-DSA keys are all supported.

## Noticing renewals

cert-converter watches `/input` for file changes and starts a scan about two seconds after the last change it sees. A full recheck also runs every `FALLBACK_SCAN_HOURS`, 6 hours by default, to catch any change the watcher missed on a network mount or after a remount. Whatever that setting says, a full recheck runs at least once every 24 hours.

When no file watch can be set up, cert-converter falls back to polling with a full recheck on that cadence. It keeps trying to return to watching. The usual cause is the host running out of inotify instances.

## Deciding what to rewrite

Each scan reads the file already at the output path and checks whether it is the one the current inputs produce. Unchanged certificates cause no write, so output timestamps change only when the content does. Because the check reads the output itself rather than a state file, a changed `PFX_PASSWORD` or `PFX_ENCODER` is picked up on the next scan. Every write goes to a temporary file first and is then renamed into place, so an app never reads a half-written file.

## Output names

By default an output is named after the certificate's own folder, not after the issuing CA's folder above it. Caddy, for example, keeps `<issuer>/<site>/<site>.crt`, and cert-converter writes `<site>/<site>.pfx`. Apps keep working when the issuer changes. `OUTPUT_LAYOUT=mirror` keeps the full path instead.

When two inputs would produce the same output name, cert-converter converts neither and turns the container unhealthy. Picking one would publish one certificate under another's name, so it leaves the choice to you. [Output files](output-files.md#output-formats-and-layout) has the details.

An input a scan has seen claim an output name keeps that claim while later scans cannot reach it. That happens behind an unreadable folder or a link the scan cannot follow, and past a stop at `MAX_SCAN_ENTRIES`. The claim ends when a scan reaches the input and finds it gone or no longer claiming the name, or when `INPUT_EXCLUDE_PATHS` covers it. The [ownership record](output-files.md#flat-ownership-record) keeps the claims across a restart.

The collision clears once fewer than two claims are left, and the remaining input converts once a scan reaches it. An input out of reach, whether or not it ever collided, still blocks a new input that claims the same name.

## Health

After each scan, the main process keeps its health verdict in memory. The verdict is healthy when the scan read `/input` and had no conversion failure and no output-name collision. The process mirrors that verdict to a file at `/dev/shm/cert-converter.healthy`, refreshing the file after each healthy scan and removing it after an unhealthy one.

The `health` subcommand passes while that file exists and is fresher than three times the guaranteed recheck cadence. That is 18 hours on the 6-hour default, and 72 hours when `FALLBACK_SCAN_HOURS` is `0`, `false` or above 24, because the 24-hour floor applies then. A staler file means the watch loop is stuck. The startup line reports both numbers, `fallback_scan` for your cadence or `disabled`, and `scan_floor` for the guaranteed one the deadline comes from.

With `METRICS_LISTEN_ADDR` set, `/healthz` reads the verdict in memory against the same deadline, so it and the healthcheck agree while the file can be written. If `/dev/shm` cannot be written, the healthcheck passes and the startup log says so, while `/healthz` still gives the true answer.

A restart removes the file until the first scan completes. That scan reads every output back and rewrites only the ones that no longer match their source, so a restart costs one read pass and no writes.

The container is unhealthy when any of these holds:

- The `/input` root cannot be read. That includes `/input` and `/output` being the same folder, or one being inside the other.
- A certificate fails to convert. The causes are a PEM or key parse error, a PFX decode failure, a certificate that does not match its key, and a failed write. The failure keeps counting while later scans cannot reach the source, for example behind an unreadable path, because nothing has shown it fixed.
- Two inputs collide on one output name under the flat layout.

It recovers on the next clean scan without a restart. Docker Engine does not act on health status itself. Docker Swarm replaces an unhealthy container, and under plain Docker Compose the restart is yours to do. Nothing tells you about an unhealthy container unless something watches Docker health, as [Monitoring and alerts](monitoring.md#knowing-the-app-is-alive) explains.

A restart does not clear a collision, so the container stays unhealthy. That is deliberate, because nothing else tells an orchestrator that an app is reading a file cert-converter refuses to update. Under the flat layout, a small record in `/output` lists each output name's claimants. The restarted process therefore keeps a claimant it cannot reach yet, and never publishes the other input under the shared name.

Health tracks only failures a restart can clear, plus a collision a restart keeps. These conditions are logged at WARN with the action to take and leave health unchanged:

- An unreadable path below `/input`, a symlink that points outside the mount or is absolute, or a folder where a certificate file belongs, unless the source behind it already had a conversion failure.
- A relative source symlink whose target does not exist inside `/input`, which counts as a deleted source.
- An `/input` tree larger than `MAX_SCAN_ENTRIES`.
- A folder below `/output` more permissive than `0750`, or a file more permissive than `0600`.
- An `/output` folder that anyone besides its owner can reach, or whose reach cannot be shown.
- A refused replacement of an output cert-converter could not read or verify.
- Files kept from a previous `OUTPUT_LAYOUT`.
- An `INPUT_EXCLUDE_PATHS` value that covers every source found.

[Monitoring and alerts](monitoring.md) has an alert rule for each of them except the two permission warnings and the dangling source link warning (`condition=dangling_source_link`), which appear only in the log.

## Design choices

- The image has no shell or package manager and runs as a non-root user.
- It opens no port unless you ask for a metrics page. Health is a file the probe reads, so the healthcheck needs no listener.
- The file watcher reacts within seconds, and the periodic recheck covers network mounts and missed events, so a renewal is never skipped.
- Output names follow the certificate's folder rather than the issuer's storage layout, so apps keep working across an issuer change.
- An ambiguous output name converts nothing and turns the container unhealthy, rather than cert-converter guessing which certificate you meant.
- The change check reads the output on disk instead of a state file, so writes happen only when the content changes and file timestamps stay meaningful.
- The one record cert-converter keeps, under the flat layout only, says which inputs claim each output name. Without it a restart would forget an input it cannot reach yet, publish another input under a contested name, or remove an output whose input is still there behind a broken link.
