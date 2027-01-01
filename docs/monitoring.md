# Monitoring and alerts

This page lists what cert-converter reports, the Grafana dashboard and the alert rules that ship with it, and how to know the container is alive. It is for readers who want to be told when a certificate stops converting. cert-converter writes one `scan complete` record to its log after every scan. Set `METRICS_LISTEN_ADDR` and it also serves a metrics page, with metric alert rules in `alerts/promql.yaml`. If you run Loki and no Prometheus, `alerts/logql.yaml` gives you the same alerts from the log.

## What you get

| You run | You get | You set up |
| --- | --- | --- |
| Prometheus, Mimir or VictoriaMetrics, with Alertmanager (the monitoring guide's starting stack adds Loki) | 15 alerts, including `CertConverterDown`, plus `up` and a [dashboard](#dashboard) of each certificate | `METRICS_LISTEN_ADDR`, a scrape job named `cert-converter`, and [`alerts/promql.yaml`](../alerts/promql.yaml) |
| Loki and Alertmanager, no metric store | 16 alerts, including one for a refused start | [`alerts/logql.yaml`](../alerts/logql.yaml) on Loki's ruler, with `LOG_LEVEL` at `info` |
| Grafana-managed alerting only | The same rules, imported into Grafana | A Prometheus or Loki data source, and one of the two rule files |
| Docker or Unraid only | Docker health, and the log | An uptime prober on `/healthz` with `METRICS_LISTEN_ADDR` set and the prober's `Host` in `ALLOWED_HOSTS`, or something that watches Docker health |

## Metrics

The metrics page is off by default, and the container then opens no port. Set `METRICS_LISTEN_ADDR` to a listen address, for example `:9468`, and cert-converter serves `GET /metrics` on it. [Reaching an app's metrics page](https://github.com/cplieger/docs/blob/main/docs/monitoring.md#reaching-an-apps-metrics-page) shows how to let your scraper reach it. Name the scrape job `cert-converter`, because `CertConverterDown` reads `up{job="cert-converter"}`.

The page has no login, so keep the port on your network. It answers the container's own requests to `localhost` or its own IP address, and the `Host` names `ALLOWED_HOSTS` lists, so set it to the name your scraper uses, such as the compose service name `cert-converter`.

Each scan sets the scan series from the same verdict it writes to the `scan complete` record. The labels carry only the values listed below, except `source`. `source` carries the path of a certificate source relative to `/input`, a file name you chose, with control and text-direction characters replaced by a space. Keep that in mind before you ship these series to a store other people read.

| Series | Type | Labels | Meaning |
| --- | --- | --- | --- |
| `cert_converter_last_scan_sources` | gauge | `outcome`: `converted`, `unchanged`, `orphan`, `unreadable`, `unresolved`, `vanished`, `unwritable`, `collided`, `excluded`, `ignored`, `failed` | Sources at each outcome in the last scan |
| `cert_converter_source_outcome` | gauge | `source`: a path under `/input`. `outcome`: `converted`, `unchanged`, `failed`, `orphan`, `unreadable`, `unwritable`, `collided`, `excluded`, `vanished` | `1` for the outcome the latest scan that reached this source gave it, `0` for the others |
| `cert_converter_source_last_conversion_timestamp_seconds` | gauge | `source` | Unix time the source was last converted. After a restart, the newest output file's modification time. `0` when the source has no output |
| `cert_converter_next_scan_timestamp_seconds` | gauge | none | Unix time of the next guaranteed recheck, which runs every `FALLBACK_SCAN_HOURS` and at least daily. A changed file under `/input` brings a scan sooner |
| `cert_converter_last_scan_sources_found` | gauge | none | Sources the last scan found under `/input` |
| `cert_converter_last_scan_unmatched_outputs` | gauge | none | Output files with no matching source that the last scan left in place, as `OUTPUT_LIFECYCLE=warn` does. `0` under `keep` or after an early stop |
| `cert_converter_last_scan_timestamp_seconds` | gauge | none | Unix time the last scan ended, `0` before the first one |
| `cert_converter_last_scan_outcome` | gauge | `outcome`: `complete`, `aborted`, `budget_stopped` | `1` for how the last scan ended, `0` for the others |
| `cert_converter_change_detection_mode` | gauge | `mode`: `watch`, `poll` | `1` for the mode the last scan ran in, `0` for the other |
| `cert_converter_condition` | gauge | `code`: `no_sources`, `all_excluded`, `orphan_removal_disabled`, `previous_layout_retained`, `cleanup_degraded`, `data_reach_wide`. `id`: `output:data` for `data_reach_wide`, the files cert-converter writes in `/output`. Empty for every other code, so Prometheus stores no `id` label on those | `1` while the last scan reported the condition, `0` otherwise. `data_reach_wide` reads the start probe's prediction until a scan runs to the end. No shipped alert reads it |
| `cert_converter_removed_artifacts_total` | counter | none | Outputs removed because their source is gone |
| `cert_converter_last_success_timestamp_seconds` | gauge | none | Unix time the last healthy scan ended, `0` before the first one. An unhealthy scan leaves it unchanged |
| `cert_converter_scan_deadline_timestamp_seconds` | gauge | none | Unix time the next healthy scan is due, three recheck intervals after the last healthy scan or the start. An unhealthy scan leaves it unchanged |
| `cert_converter_build_info` | gauge | `version` | Always `1`. `version` is the release the image was built from |

Every labelled scan count starts at `0`, so each rule sees its series from the first scrape. The page also carries the Go runtime and process families (`go_*`, `process_*`) under the names Go's official Prometheus client uses, so stock Go dashboards work. The bundled [dashboard](#dashboard) shows the `cert_converter_*` series in Grafana.

[Scan counts and the scan complete record](scan-counts.md#per-source-series) says when a per-source series appears and when it leaves.

## Logs

cert-converter writes logfmt records to standard error, with every timestamp in UTC. Go renders the level in capitals, such as `level=WARN`.

- `starting cert watcher` opens each start and lists the settings in use, the user the container runs as, and both scan cadences as `fallback_scan` and `scan_floor`.
- A stop signal during start-up ends the start with `shutting down` at INFO and exit 0 once the configuration load, the volume check or the metrics listener bind returns, with no refusal record, even when that step refused. A fault that lands in the same instant as the stop is reported at the next start if it persists. A scan the stop signal ends, at any step, logs `scan interrupted by shutdown` at INFO and none of its own records but the removals it completed (`removed output artifacts that are no longer requested`, `reaped stale temp files`). Its counts, conditions and metrics stay as the last finished scan left them. The stop signal itself turns the health verdict unhealthy and `/readyz` `503`, as always. A watch loop that ends then logs `shutting down`.
- `wrote pfx` and `wrote pem` name each file written.
- A scan logs its records when it ends, in the order it made them, each with the time it was made, at the levels `LOG_LEVEL` lets through. One scan holds an estimated 8 MiB of per-path records that can be dropped. Past that, the rest are dropped and one WARN, `this scan logged more detail than one scan holds; the rest of its per-path records were dropped`, gives their number under `dropped`. Records about the whole scan, standing conditions and their clears, certificate observations and the removal records are never dropped. The scan charges each of those 400 bytes plus its own text, about what it holds in memory until the scan ends, so a tree where many paths report a problem of their own needs that much more memory per such path.
- A standing problem, such as an unreadable path, is logged once when it appears, again when its count changes, once when it clears and once after each restart. The clearing record is `standing condition cleared`, with the `condition` and how long it `lasted`.
- `conversion failed` follows the same rule for each source it names and carries `condition=conversion_failed`: an ERROR for each source, logged again when its cause changes. While it holds, later scans log it at Debug.
- A `conversion_failed` condition clears when a scan reaches the source and it no longer fails, or when a scan of the whole tree no longer finds the source.
- `a file cert-converter wrote in /output is not shown owner-only` is one standing WARN with `condition=data_reach_wide`, for all of cert-converter's files in `/output`: one of them reads wider than its mode allows (`OUTPUT_FILE_MODE`), or its reach could not be shown. It names the widest `grant`, that file's `reach`, the number of `files` and the `first` one (until a scan has listed the whole of `/output`, the start probe's prediction counts too, and while it is the widest there is no `first`), and is logged again when the grant changes. It clears once every file reads within its mode or is gone. [File modes](output-files.md#file-modes) says how each file is read.
- The per-path WARNs about `/input` follow the same rule and carry a `condition` field. `unreadable_path` names under `path` the file that could not be read, or that is not a regular file where a source or key belongs. When that file is not the certificate itself, as for a private key, `source` names the certificate it belongs to. `unresolved_symlink` names a symlink the scan cannot follow, an absolute one included. `dangling_source_link` names a relative source or key symlink whose target does not exist inside `/input`, which counts as a deleted source.
- Under the flat layout, three WARNs report the [ownership record](output-files.md#flat-ownership-record). `claims_rebuilt` and `claims_unreadable` are logged once at start, and `claims_unwritable` is a standing problem. None of them affects health or a count, and no alert rule reads them.
- With `METRICS_LISTEN_ADDR` set, each request to the listener writes an `httpserver.request.answered` record, at Debug for `/metrics`, `/healthz` and `/readyz` and at `INFO` for any other path.
- Look for a `remediation` field on warnings and errors. When present, it names the action to take.
- A field that carries a path, an error or a list of paths is at most 4096 bytes. A longer one is cut and ends in `...(truncated)`.

`scan complete` closes every scan that is not cut short by a shutdown, and the log rules read it, so keep `LOG_LEVEL` at `info` if you use them. [Scan counts and the scan complete record](scan-counts.md) lists its fields and how the counts behave across a partial scan.

## Alerting

Load [`alerts/promql.yaml`](../alerts/promql.yaml) or [`alerts/logql.yaml`](../alerts/logql.yaml), not both. They hold the same alerts under the same names. Loading both sends each alert twice, under different labels. [Loading metric alert rules](https://github.com/cplieger/docs/blob/main/docs/monitoring.md#loading-metric-alert-rules) and [Loading an app's alert rules](https://github.com/cplieger/docs/blob/main/docs/monitoring.md#loading-an-apps-alert-rules) show how.

Three alerts exist in one file only. `CertConverterStartupRefused` and `CertConverterChangeDetectionDead` are log rules only, because the process exits and leaves no series to read. In `alerts/promql.yaml`, `CertConverterDown` covers both. `CertConverterDown` is a metric rule only, and in `alerts/logql.yaml` `CertConverterScanStalled` covers it.

Every state alert reads the last scan. It fires at the first scan that sees the problem and holds while the problem lasts. It resolves at the next scan that does not see it.

| Alert | Fires when | Severity |
| --- | --- | --- |
| `CertConverterDown` | nothing has scraped the metrics page for 5 minutes, because the container is down or the scrape cannot reach it | critical |
| `CertConverterStartupRefused` | a setting is invalid or a mount is missing or unreadable, so the process exited before its first scan | critical |
| `CertConverterConversionFailed` | the last scan could not convert a source, so its output is stale or missing and the container is unhealthy | warning |
| `CertConverterOutputNameCollision` | two inputs claim the same flat output name, so none of them converts and the container is unhealthy | warning |
| `CertConverterOutputWriteRefused` | an `/output` condition no restart clears refused a write, so a stale file is left as found | warning |
| `CertConverterScanAborted` | the last scan ended early, usually because `/input` or `/output` could not be opened or walked | warning |
| `CertConverterInputTreeTooLarge` | the last scan stopped at `MAX_SCAN_ENTRIES`, so every certificate past that point is unconverted | warning |
| `CertConverterChangeDetectionDegraded` | the last scan ran in poll mode. It clears on the first scan with a working file watch | warning |
| `CertConverterChangeDetectionDead` | the watch loop ended for a reason other than shutdown, and the process exited for a restart | critical |
| `CertConverterInputPathUnreachable` | the last scan could not read an `/input` path or resolve a symlink, so its certificates were skipped | warning |
| `CertConverterNoCertificateSources` | the last scan found neither a complete PEM pair nor a PFX or P12 bundle, so no output is produced | warning |
| `CertConverterEverySourceExcluded` | `INPUT_EXCLUDE_PATHS` covers every source found, so the scan converted nothing | warning |
| `CertConverterOutputCleanupDegraded` | leftover temporary files under `/output`, each holding a private key, cannot be removed | warning |
| `CertConverterOrphanRemovalDisabled` | the last scan could not prove a file is orphaned, so `OUTPUT_LIFECYCLE=sync` removed nothing | warning |
| `CertConverterPreviousLayoutRetained` | `sync` found files from a previous `OUTPUT_LAYOUT` and kept them, because the layout is not set explicitly | warning |
| `CertConverterScanStalled` | in `alerts/promql.yaml`, no healthy scan by 15 minutes past the scan deadline. In `alerts/logql.yaml`, no finished scan in 13 hours | warning |

Thresholds and the `severity` labels are starting points. Change the `container` selector to the label your log collector sets, such as `job` or `service`, and keep the scrape job name `CertConverterDown` reads.

Load the rule file of the release you run. An older image serves no deadline, so the metric `CertConverterScanStalled` cannot fire. [Alert details](alert-reference.md) sizes the alert windows and explains each rule.

## Dashboard

[`grafana-dashboard.json`](../grafana-dashboard.json) imports as the Cert Converter dashboard. It reads the metrics above from a Prometheus data source and needs Grafana 13.2 or newer. When you run more than one container, the cert-converter variable picks the instance to show. It has one page of three rows:

- Needs attention appears only while an alert from `alerts/promql.yaml` fires, with one tile per rule. Each tile reads its rule's `ALERTS` series, which Prometheus and the Mimir ruler store beside your metrics. The row stays hidden while those rules are not loaded. `CertConverterStartupRefused` and `CertConverterChangeDetectionDead` read the log, so they have no tile.
- Now opens with four tiles: Outputs match inputs, which answers Yes, or No with the most urgent reason, then Certificates, Errors and Warnings. Errors counts the certificates that make the container unhealthy, and Warnings the other problems. A second line of tiles shows when the latest scan and the latest healthy scan ended, and when the next scan is due. The table below them lists each certificate with its state and when it was last converted, problems first.

The dashboard is versioned with the image, and the `grafana-dashboard.json` of release `<tag>` matches the metrics that image serves. Each release attaches it with its checksum at `https://github.com/cplieger/cert-converter/releases/download/<tag>/grafana-dashboard.json`, and each image publish pushes it as the OCI artifact `ghcr.io/cplieger/cert-converter/dashboard:<tag>`. The file sets `metadata.name` to `cert-converter`, which Grafana uses as the dashboard UID. Importing a newer copy over the old one updates it in place.

## Knowing the app is alive

| Route | Method | Port | Login | Answers |
| --- | --- | --- | --- | --- |
| `/healthz` | `GET`, `HEAD` | `METRICS_LISTEN_ADDR`, only when it is set | none | `200 {"status":"ok"}`, or `503 {"status":"unhealthy","reasons":[...]}`, or `403 host_not_allowed` for a `Host` not in `ALLOWED_HOSTS` |
| `/readyz` | `GET`, `HEAD` | the same port | none | `200` once ready, or `503`, with no body, or `403 host_not_allowed` for a `Host` not in `ALLOWED_HOSTS` |
| `/metrics` | `GET`, `HEAD` | the same port | none. Keep the port on your network | Prometheus text format, or `403 host_not_allowed` for a `Host` not in `ALLOWED_HOSTS` |

**What healthy means.** The last scan read `/input` with no conversion failure and no output name collision, and it finished within three guaranteed recheck cadences. That is 18 hours at the 6-hour default, and 72 hours when the 24-hour floor applies. Until the first scan after a start finishes, the answer is `503`. Each failing check adds one sentence to `reasons`. Problems a restart cannot fix, such as an unreadable path below `/input`, leave health unchanged and show on `/metrics` and in the log. [How cert-converter works](how-it-works.md#health) lists them.

**What ready means.** `/readyz` answers 200 once a scan since the start has finished, whatever it found, including one stopped at the `MAX_SCAN_ENTRIES` ceiling, and while the container has not begun to stop. The settings and both mounts are checked before the port opens, so that scan is all `/readyz` waits for. Once it ends, every source it reached and could convert has its output, and change detection is running.

A conversion failure or a name collision does not make the container unready, because `/healthz` reports those. A scan that aborts, for example one that finds `/input` and `/output` overlapping, keeps `/readyz` at `503` until a later scan finishes. `/readyz` turns `503` for good when the container receives its stop signal.

**Docker health.** The image checks itself every 30 seconds with `/cert-watcher health`, which reads the health file the app refreshes after each clean scan at `/dev/shm/cert-converter.healthy`. If that file cannot be written, the check passes and the log says so once, while `/healthz` on the metrics listener still gives the true answer. Docker marks the container unhealthy after 3 failures, and allows 15 seconds after a start. Docker's health status notifies nobody on its own, and Docker does not restart an unhealthy container.

**Who is told.**

| You run | A dead app | A wedged app |
| --- | --- | --- |
| Prometheus with these rules | `CertConverterDown` | `CertConverterScanStalled`, and `/healthz` turns `503` |
| Loki only | `CertConverterStartupRefused` or `CertConverterChangeDetectionDead` when it exits with an error, then `CertConverterScanStalled` | `CertConverterScanStalled` |
| Docker or Unraid only | an uptime prober on `/healthz` with `METRICS_LISTEN_ADDR` set and the prober's `Host` in `ALLOWED_HOSTS`, or something that watches Docker health | the same |

**Probing from outside.** With `METRICS_LISTEN_ADDR` set, check `GET http://<host>:<port>/healthz` on its port and pass on status 200 only. List the prober's `Host`, the name or IP in its URL, in `ALLOWED_HOSTS`, or the probe gets `403 host_not_allowed`. Do not match the body. Use a 5-second timeout, check every 60 seconds, alert after 3 failures, and wait 15 seconds after a first start.

In Kubernetes, point the readiness probe at `GET /readyz` and keep the liveness probe a `tcpSocket` probe on the port. An `httpGet` probe sends the pod IP as its `Host`, and that IP changes with each pod, so give the probe a `Host` header in `httpHeaders` that `ALLOWED_HOSTS` lists. The `tcpSocket` probe sends no `Host` and needs no entry. Keep liveness off `/healthz`, because a restart does not clear every condition it reports, such as a name collision.

With `METRICS_LISTEN_ADDR` unset, the app opens no port, so nothing outside the container can probe it. Watch Docker health, or set `METRICS_LISTEN_ADDR`, list the prober's `Host` in `ALLOWED_HOSTS` and probe its `/healthz`.
