# Scan counts and the scan complete record

This page explains the numbers cert-converter reports. It covers when each per-source metric series appears, the fields of the `scan complete` log record, and how the counts behave across a partial scan. It is for readers reading the metrics or the logs closely.

## Per-source series

The per-source series appear after the first scan. A source leaves them when a scan proves it gone, and two scans can prove that:

- A scan that ran to the end read the source's folder and no longer found the source.
- A scan that stopped at `MAX_SCAN_ENTRIES` read the folder in full before it stopped and did not find the source. It also proves the source gone when its file is missing from the folder it stopped in.

A source the scan did not reach keeps its previous outcome and time. A source the scan could not read takes its new outcome only when that outcome is more urgent. The [Outputs match inputs](monitoring.md#dashboard) tile ranks outcomes in the same order of urgency.

## The scan complete record

`scan complete` closes every scan that is not cut short by a shutdown. It is `INFO` when the scan covered the whole tree. It is `WARN` when the scan aborted or stopped at `MAX_SCAN_ENTRIES`, with an `error` field on an abort. The log rules read this record at either level, so keep `LOG_LEVEL` at `info` if you use them. Every field except `error` is a number.

| Field | Meaning |
| --- | --- |
| `total` | PEM pairs, bundles and orphan `.crt` files the scan classified, whatever their outcome, except those listed below the table |
| `converted`, `unchanged` | Sources written this scan, and sources whose output already matched |
| `orphan` | `.crt` files with no `.key` beside them |
| `unreadable`, `unresolved` | Paths that could not be read or are not a regular file where a source or key belongs, and symlinks that could not be resolved |
| `vanished` | Paths that disappeared during the scan |
| `unwritable` | Outputs left as found because a write was refused |
| `collided` | Sources that share a flat output name with another source |
| `excluded`, `ignored` | Sources under `INPUT_EXCLUDE_PATHS`, and bundles skipped while bundle input is off |
| `removed` | Outputs removed this scan because their source is gone |
| `unmatched_outputs` | Outputs with no matching source that this scan left in place |
| `failed` | Sources that failed to convert, including one whose earlier failure this scan could not reach |
| `aborted`, `budget_stopped` | `1` when the scan ended early, or stopped at `MAX_SCAN_ENTRIES` |
| `polling` | `1` when the scan ran in poll mode instead of watching for changes |
| `no_sources`, `all_excluded` | `1` when the scan found no source at all, or found sources and excluded every one |
| `orphan_removal_disabled` | `1` when `OUTPUT_LIFECYCLE=sync` could not prove an output orphaned, so it removed nothing |
| `previous_layout_retained` | `1` when `sync` kept files from a previous `OUTPUT_LAYOUT` |
| `cleanup_degraded` | `1` when leftover temporary files under `/output` could not be removed |
| `data_reach_wide` | `1` when a file cert-converter wrote in `/output` reads wider than `OUTPUT_FILE_MODE` allows, or its reach could not be shown. A file a scan could not read keeps its last reading |

`total` leaves out a bundle skipped while bundle input is off, and a bundle a higher-precedence sibling shadows. It also leaves out an unreadable entry, a vanished entry and an unresolved symlink, which the walk could not enter. A folder or other non-regular file where a source file should be counts in `unreadable`. It counts in `total` only as a claimant of a name collision, and the scan still counts the sources inside such a folder. A relative source symlink whose target does not exist inside `/input` is a deleted source and is in no count.

A scan that did not see the whole tree cannot prove a problem gone, so its record keeps what the previous scan reported.

- `failed`, `orphan` and `unwritable` count the certificates in that state in `cert_converter_source_outcome`. That covers a scan that aborted, stopped at `MAX_SCAN_ENTRIES` or finished without reading every path. A certificate the scan did not reach or could not read keeps its previous problem there, unless its new state is more urgent. One the scan converted no longer counts as failed.
- When the scan aborted or stopped at `MAX_SCAN_ENTRIES`, `unreadable` and `unresolved` stay at least at the previous scan's values, because they also count folders and links that are no certificate. So do `orphan_removal_disabled` and `previous_layout_retained`. `collided` does so only when the scan aborted. A scan that stopped at `MAX_SCAN_ENTRIES` counts the claimants it knows of.
- `no_sources` and `all_excluded` carry over from the previous scan when the scan aborted or stopped at `MAX_SCAN_ENTRIES`. They also carry over when the walk finished but left an unreadable path, an unresolved symlink, a vanished path or a stored flat claim it could not reach. `no_sources` keeps the previous value unless this scan's `total` is above its `orphan` count. `all_excluded` keeps it unless this scan's `excluded` count is below its `total`.
- An unresolvable symlink named like a certificate, a key or a bundle also makes those two values carry over when it hides something cert-converter keeps. That is a stored flat claim, a conversion failure, an unreadable path or an unwritable output under it, or a mirrored output folder at its path.
- The next scan that covers the whole tree resets every value.

An aborted scan turns the container unhealthy. So does a failed conversion or a name collision, including a failure kept for a certificate the scan could not reach. The other carried values leave health unchanged.
