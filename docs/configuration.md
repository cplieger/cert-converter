# Configuration

This page explains every cert-converter setting, the two mounts and the permissions of the files it writes. It is for readers who want to change more than the quick start sets.

## Where settings live

Every setting is an environment variable. The container reads them once when it starts, so recreate the container after a change. The startup line, `starting cert watcher`, shows the settings in use, and never the passwords themselves. A WARN or error about a value cert-converter cannot use names the setting, and the position of the entry in a list, but never the value, because a secret pasted into the wrong variable would otherwise reach the log. The `health` subcommand also reads `FALLBACK_SCAN_HOURS` on every probe, and it never logs a warning about it.

## Passwords

| Variable | Description | Default |
| --- | --- | --- |
| `PFX_PASSWORD` | The one password every PFX file carries, needed unless `PFX_PASSWORD_FILE` is set. A blank value stops the container at start. | required |
| `PFX_PASSWORD_FILE` | Path to a Docker secret holding that password. It wins over `PFX_PASSWORD`. | _(unset)_ |
| `PFX_ALLOW_EMPTY_PASSWORD` | Set to `true` to allow a blank password, which leaves the private key in each PFX file unprotected. | `false` |

The container refuses to start when `PFX_PASSWORD` is empty or blank, unless `PFX_ALLOW_EMPTY_PASSWORD=true` is set. Blank means whitespace only, or invisible characters only, such as a byte-order mark. It also refuses a value that PKCS#12 cannot encode, because such a value produces bundles no consumer can open with the configured secret. Three kinds of value are refused this way. They are a character outside the Basic Multilingual Plane, a byte sequence that is not valid UTF-8, and an embedded NUL.

`PFX_PASSWORD_FILE` reads a Docker secret, a Podman secret or any other mounted file, as [Secrets in files](https://github.com/cplieger/docs/blob/main/docs/hardening.md#secrets-in-files) shows. When the file was read and `PFX_PASSWORD` also holds a non-blank value, a WARN says `PFX_PASSWORD` is ignored. A file that stops the container at start draws no such WARN. With `PFX_ALLOW_EMPTY_PASSWORD=true` and a blank file, the WARN says to write a usable password to the file, or to set a `PFX_PASSWORD` that PKCS#12 can encode and unset `PFX_PASSWORD_FILE`. A configured file never falls back to `PFX_PASSWORD`. A `PFX_PASSWORD_FILE` set to an empty or whitespace-only path stops the container at start, so remove the variable rather than blanking it; `INPUT_PFX_PASSWORD_FILE` is refused the same way.

- The file is read once, bounded at 1 MB, and used verbatim apart from at most one trailing line ending. Whitespace inside or around the password stays part of it.
- Leading or trailing whitespace draws a WARN on either channel, because every consumer must type that whitespace too.
- The path must already be in cleaned form and must not traverse. `/run/secrets/../secrets/pfx`, a redundant `//`, a `./` prefix and a trailing `/` are all refused.
- An unusable file stops the container at start, and `PFX_ALLOW_EMPTY_PASSWORD=true` does not change that. Unreadable, oversized and rejected-path files are all unusable.
- A blank file is refused exactly like a blank `PFX_PASSWORD`, so the opt-out means one thing however the secret arrives.

With `PFX_ALLOW_EMPTY_PASSWORD=true`, the generated PFX files protect the private key with an empty password, which is effectively no protection. It is not recommended.

## Encoding profiles

`PFX_ENCODER` picks the cipher suite of every generated PFX file. The [go-pkcs12 documentation](https://pkg.go.dev/software.sslmate.com/src/go-pkcs12#pkg-variables) describes each one.

| Value | Encoding | Use it for |
| --- | --- | --- |
| `modern2023` | AES-256-CBC with SHA-256 | the default, and what current software reads |
| `modern2026` | AES-256-CBC with PBMAC1 | consumers built on OpenSSL 3.4.0 or later |
| `legacy` | 3DES with SHA-1 | older devices |
| `legacyrc2` | RC2-40 with SHA-1 | a device that accepts nothing else |

`modern` is an alias for `modern2023`, and `legacy` is recorded as `legacydes` in the startup log. An unrecognized value logs a WARN and uses `modern2023`.

Both legacy profiles log a WARN at start, because their single-iteration SHA-1 MAC lets the password be searched offline at about one hash per guess. A 40-bit RC2 key is also brute-forceable, so the private key in a `legacyrc2` bundle is protected only nominally. If you use it, keep the output folder and every copy of it as private as the private keys themselves.

## Output formats and layout

`OUTPUT_FORMATS` is a comma-separated list, and every format in it is kept current for every source. The default is `pfx`.

- `pfx` writes a PKCS#12 bundle for each certificate.
- `pem` writes a `<name>.crt` and `<name>.key` pair. A PEM source is copied verbatim, and a bundle source is decoded and written as PEM. The `.key` file is a plaintext private key on disk. [Security](hardening.md#passwords-and-private-keys) explains when to turn it on.
- An unrecognized entry is ignored with a WARN, whose `positions` field counts entries from 1. A value with no usable entry falls back to the default.
- An invalid value also forces `OUTPUT_LIFECYCLE=warn`, so a typo can never enable deletion under a format set you did not choose.
- Switching a format off leaves its old files in place under `warn` and `keep`. Under `sync` they are removed, because setting `OUTPUT_FORMATS` explicitly states that the remaining set is complete.

`OUTPUT_LAYOUT` decides where files land under `/output`.

- `flat`, the default, names each output after the certificate's own folder. `<issuer>/<site>/<site>.crt` becomes `<site>/<site>.pfx`, so the paths your apps mount never contain the issuing CA's folder, and a change of issuer is invisible to them.
- `mirror` reproduces each source's full path under `/input`.
- Two sources that map to one flat output name are a collision. None of them is converted, an ERROR names the shared name, the number of claimants and a sample of them, and the container stays unhealthy. Rename one source folder, or set `mirror`. The collision holds across a restart, as [the ownership record](#flat-ownership-record) explains.
- An unrecognized value uses the default and forces `OUTPUT_LIFECYCLE=warn`.
- Under `sync`, files laid out for the other layout are removed only when `OUTPUT_LAYOUT` is set explicitly. While it is unset they are kept and reported, so an image upgrade never deletes a tree your apps still mount.

## Bundle input

| Variable | Description | Default |
| --- | --- | --- |
| `INPUT_PFX_PASSWORD` | Password for PFX or P12 files under `/input`. Bundle input stays off while it is unset. | _(unset)_ |
| `INPUT_PFX_PASSWORD_FILE` | Path to a file holding that password | _(unset)_ |

While no input password is set, bundle input is off. `.pfx` and `.p12` files are ignored, and PEM pairs convert as always. A configured value must not be blank, because the bundle's authenticity is checked against it before any parsing work. It must also meet the same encoding rules as `PFX_PASSWORD`. A bundle that fails to decode counts as a conversion failure.

`INPUT_PFX_PASSWORD_FILE` follows the same rules as `PFX_PASSWORD_FILE`. It wins over `INPUT_PFX_PASSWORD`, is read once, is bounded at 1 MB and is used verbatim apart from at most one trailing line ending. An unusable file stops the container at start, and a blank file is refused like a blank `INPUT_PFX_PASSWORD`.

## Excluding paths

`INPUT_EXCLUDE_PATHS` is a comma-separated list of paths under `/input`, relative to the mount, that cert-converter must not convert. Use it when the mount also holds certificates that are not yours to convert, so no PFX bundle or PEM copy of their private keys is produced.

- A path naming a folder covers everything beneath it. A path naming a file covers that file.
- Excluding one spelling of a name never strands another, so excluding `site.crt` still lets a `site.pfx` beside it convert.
- Files cert-converter produced earlier for an excluded path become ordinary orphans, and `OUTPUT_LIFECYCLE` decides them as it does when you switch a format off. `keep` is silent, `warn` reports them and `sync` removes them. Cleanup keeps working for every other source.
- An entry that is absolute, climbs above the mount or names the mount itself is reported by its position in the list and ignored. Such an entry also forces `OUTPUT_LIFECYCLE=warn`, so a value cert-converter could only partly parse never authorizes a deletion.
- When every source found is excluded, the scan produces nothing and a WARN says so.

Do not use permissions to leave out a path. A path cert-converter cannot read counts as unreadable, which turns off cleanup for every scan and reports a standing warning. An excluded path leaves cleanup working.

## Removing old output

`OUTPUT_LIFECYCLE` decides what happens to output files cert-converter no longer produces. That happens when the source left `/input`, when `INPUT_EXCLUDE_PATHS` now covers it, or when a format or layout you changed no longer emits it. For a PEM pair, the source is gone only when both the certificate and the private key are gone.

- `warn`, the default, logs those files, counts them in `cert_converter_last_scan_unmatched_outputs` and leaves them in place.
- `sync` deletes them so `/output` tracks `/input`, after a recheck 30 seconds later confirms the source is still gone. Under the flat layout that recheck reads `/input` again from the start.
- `keep` is silent and never deletes.
- An unrecognized value logs a WARN and uses `warn`.

Only `sync` ever deletes anything, and it removes only files in cert-converter's own output shape, never a folder. It deletes nothing unless the scan proves it read `/input` completely. That proof needs at least one source found, a walk that finished within `MAX_SCAN_ENTRIES`, and no unreadable path, unresolvable symlink, conversion failure or output-name collision. A scan without that proof logs `orphan removal is disabled for this scan` and removes nothing, so a broken or empty mount is never read as "every certificate was deleted". Every scan that deletes something logs a WARN with the count and a sample of the paths.

A symlink is unresolvable when it leaves `/input`, loops, or is absolute, even one naming a path inside `/input`. An unresolvable symlink named like a bundle counts as an unreadable bundle and stops removal. That does not apply while bundle input is off or a PEM pair of the same name shadows the link, because cert-converter then never reads it.

An unresolvable symlink named like a certificate or key stops removal only when it is read with its pair and counts as an unreadable path. Otherwise `sync` keeps the outputs of every input cert-converter has seen behind the link, after a restart too, and a WARN names the link while it hides one.

An output whose `<name>.key` is still present is kept and reported by its own WARN, because a half-written or half-deleted pair does not prove the certificate is gone. Finish the change under `/input` by adding the matching `<name>.crt` or removing the leftover `<name>.key`, and the next scan removes the output. A `<name>.key` symlink cert-converter cannot resolve keeps the output too, because it may still lead to a private key.

A relative source or key symlink whose target does not exist inside `/input` counts as deleted, so under `sync` its outputs go as a deleted source's do. A WARN with `condition=dangling_source_link` names the link and its target when it appears and once after each restart. A `standing condition cleared` record follows once the link is fixed or removed. An absolute symlink is unresolvable whether or not its target exists, so make links under `/input` relative.

A folder, or anything else that is not a regular file, at a source or key name does not count as deleted. It counts as an unreadable path, keeps its outputs, stops removal and draws a WARN until you replace it with a regular file.

## Flat ownership record

Under `OUTPUT_LAYOUT=flat`, cert-converter keeps a small record at `/output/.cert-converter-claims.json`. For each output name it lists the inputs that claim the name and the input whose conversion wrote the current outputs. It holds paths under `/input` and no key material, is written at mode `0600`, and changes only when a claim or an owner does.

The record carries two things across a restart. A name collision stays a collision while one of its inputs is out of reach, so the restarted process never publishes the other input under the shared name. Under `sync`, an output whose source is gone is removed only once a scan has reached the input that wrote it. That scan must find the input gone, no longer claiming the name, or covered by `INPUT_EXCLUDE_PATHS`.

An output whose input sits behind an unreadable folder or an unresolvable symlink is kept. Outputs of a format you switched off, or laid out for another `OUTPUT_LAYOUT`, are removed as before, because that removal rests on the setting and not on a source being gone.

- Deleting the file is safe. The next scan rebuilds it, and when `/output` already holds outputs a WARN with `condition=claims_rebuilt` says that an output whose input that scan cannot reach is not protected during it.
- A file cert-converter cannot use, because it is unreadable, damaged, too large, from an unknown version or not a regular file, draws one WARN with `condition=claims_unreadable` at start. The process then starts from an empty record and replaces the file at the next change.
- A failed write draws a standing WARN with `condition=claims_unwritable`. The running process keeps using its record in memory and retries at the next scan, but a restart before a write succeeds forgets which input owns each output.
- None of these affects health or a scan count.
- The file is never removed, counted or reported as an output, and apps that read `/output` can ignore it.
- `OUTPUT_LAYOUT=mirror` writes no record and leaves an existing one untouched, because a mirrored output's path already names its source.

## Scan cadence and size

`FALLBACK_SCAN_HOURS` sets the hours between full rechecks of `/input`. They catch any change the file watcher missed, for example on a network mount. The default is `6`.

- Only an explicit `0` or `false` turns it off. That stops rechecks on your cadence, but cert-converter still rechecks the whole tree and refreshes its health marker at least once every 24 hours, so a missed renewal is converted late rather than never. Startup logs a WARN naming that delay.
- An empty, whitespace or invalid value uses the 6-hour default, so a blank never turns off the recheck by accident.
- A value above `87600` (10 years) is clamped to that ceiling, and any cadence above 24 hours runs at the 24-hour floor.
- An invalid or clamped value is reported by a WARN at start only.

`MAX_SCAN_ENTRIES` is how many `/input` paths one scan reads before it stops. The default is `10000`.

- When a scan reaches it, the scan converts and removes nothing further. A WARN names the path it reached, and health stays unchanged, because no restart shrinks the tree. Cleanup is skipped for that scan.
- If your certificate tree is larger than the default, raise this and the container's memory limit together. One scan's memory grows with the total length of the paths it reads, not only with their number. Raising this alone can push the scan past a fixed memory limit, where it is killed and converts nothing at all.
- Where the memory limit cannot move, lower this ceiling or set `OUTPUT_LIFECYCLE=keep`, which skips the walk of `/output`.
- An empty, whitespace, invalid, zero or negative value uses `10000`, and a value above `200000` is clamped to that ceiling. Either repair is reported by a WARN at start that names the setting and the value used instead, the default or the ceiling, never the value you set. No value turns the budget off.

## Metrics

| Variable | Description | Default |
| --- | --- | --- |
| `METRICS_LISTEN_ADDR` | Address for a Prometheus metrics page, `/healthz` and `/readyz`, for example `:9468`. Empty opens no port. | _(unset)_ |
| `ALLOWED_HOSTS` | Comma-separated `Host` names or IPs that port serves, such as `cert-converter,192.0.2.10`. Unset serves every `Host`. | _(unset)_ |

`METRICS_LISTEN_ADDR` is a listen address, a host and a port or a port alone such as `:9468`. While it is unset or empty, cert-converter opens no port.

- Leading and trailing spaces and invisible characters are removed, so `" :9468"` listens on `:9468`.
- The address is bound at startup, before the first scan. An address that is malformed or already taken stops the container with one error naming `METRICS_LISTEN_ADDR`, and cert-converter never falls back to another address. Once bound, a `serving metrics, healthz and readyz` record gives the address.
- `ALLOWED_HOSTS` limits the `Host` names the listener serves. A request whose `Host` is not listed gets `403` with the code `host_not_allowed`, so a scraper or a prober must use a listed name. List the name your scraper puts in its target, such as the compose service name `cert-converter` for `cert-converter:9468`. A request from the container itself passes, so the Docker health check needs no entry.
- An entry no `Host` can match, such as one with a scheme, a path or a CIDR prefix, is ignored. A WARN at start names its position in the `positions` field, counting from 1, and the other entries still apply. A list with no usable entry left refuses every `Host` but the container's own requests.
- The listener answers `GET /metrics`, `GET /healthz` and `GET /readyz` with no login, so keep the port on your network. [Monitoring and alerts](monitoring.md) lists the series and what `/healthz` and `/readyz` answer.

## Logging

`LOG_LEVEL` sets the minimum log level, `debug`, `info`, `warn` or `error`, without regard to case. slog offsets such as `info+2` work too. An unrecognized value falls back to `info`. The log alert rules read an `info` record, so they need `info` or lower.

`debug` adds the reason each source was skipped, each deletion's own path, each symlink to a folder, which the scan reaches under the folder's own path, and the file-watch events. A source is skipped because it is an orphan, unchanged or excluded, because it is a bundle while bundle input is off, because a higher-precedence sibling shadows it, or because its folder is unreadable.

## Volumes and file permissions

`/input` is the certificate folder, mounted read-only.

- A source is a PEM pair, which is `<name>.crt` with its private key as `<name>.key` in the same folder. Once `INPUT_PFX_PASSWORD` is set, a `<name>.pfx` or `<name>.p12` bundle is a source too.
- When one name has both, the PEM pair wins and the bundle is skipped.
- Files with any other extension are ignored. A certbot folder of `fullchain.pem` and `privkey.pem` produces no output and logs `no certificate sources found under the input root`.
- The whole tree is searched to any depth, so every source under the mount is converted. To narrow it, mount the folder you want converted, or list the paths to skip in `INPUT_EXCLUDE_PATHS`.
- The folder and its files must be readable by the user in `user:`. Set `PUID` and `PGID` to the user and group that own the certificate files. Caddy writes each renewed certificate with mode `0600`, readable by its owner only, so a `chgrp` or `chmod` on the files is lost at the next renewal.

`/output` holds the converted files and, under the flat layout, the [ownership record](#flat-ownership-record). It must be writable by the user in `user:`. File paths follow `OUTPUT_LAYOUT`.

Create the host output folder, owned by that user, before the first start. With the default user, run `mkdir -p /path/to/converted/output && sudo chown 1000:1000 /path/to/converted/output`. If `.env` sets `PUID` and `PGID`, use those numbers. If `/output` is not writable, the startup log says so and every conversion fails.

Generated files are mode `0600` and the folders cert-converter creates are `0750`, all owned by that user. The output folder must keep that mode. If inherited ACL entries widen new files there, the startup log warns, every write is refused, and the `remediation` field names the entries to remove. The app that reads them must run as the same user or as a privileged process. Group membership is not enough, because mode `0600` gives the group no read access.

cert-converter never changes the mode of what it finds under `/output`. An output folder more permissive than `0750`, or a file more permissive than `0600`, draws a WARN naming the mode and is left as found.

The WARN is logged when cert-converter first finds the mode, again when the mode changes and once after each restart. A `standing condition cleared` record follows once the mode is tightened or the path is gone. Tighten it yourself, because a group-writable or world-writable output folder lets any other process on that mount replace a file. A file cert-converter writes again, for example after a renewal, lands at `0600`.

An inherited ACL that widens new files, for example on ZFS, stops `/output` from keeping mode `0600`. So does a filesystem that does not store Unix file modes. cert-converter then writes nothing there, and the startup log warns about it at once and names the fix.

## Commands

The binary is `cert-watcher`, and it takes one subcommand. The image supplies `watch` as its default command, so `docker compose up` needs nothing extra.

| Command | Description |
| --- | --- |
| `cert-watcher watch` | Starts the watcher. This is the image's default command |
| `cert-watcher health` | Checks the health marker and exits 0 or 1. The image's `HEALTHCHECK` runs it |

Any other arguments, and no arguments at all, print the usage and exit 2. Without that rule, `docker exec <container> /cert-watcher` would start a second watcher over the same `/input` and `/output` and clear the first one's health marker. Use `docker exec <container> /cert-watcher health` to read the marker, and leave the running watcher alone.
