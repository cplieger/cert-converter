# Configuration

This page explains the cert-converter settings other than the output-file settings, the two mounts and who can read the files it writes. [Output files](output-files.md) explains `OUTPUT_FORMATS`, `OUTPUT_LAYOUT`, `OUTPUT_LIFECYCLE` and `OUTPUT_FILE_MODE`. It is for readers who want to change more than the quick start sets.

## Where settings live

Every setting is an environment variable. The container reads them once when it starts, so recreate the container after a change. The startup line, `starting cert watcher`, shows the settings in use, and never the passwords themselves. A WARN or error about a value cert-converter cannot use names the setting and, for a list, the position of the entry. It never names the value, because a secret pasted into the wrong variable would otherwise reach the log. The `health` subcommand also reads `FALLBACK_SCAN_HOURS` on every probe, and it never logs a warning about it.

## Passwords

| Variable | Description | Default |
| --- | --- | --- |
| `PFX_PASSWORD` | The one password every PFX file carries, needed unless `PFX_PASSWORD_FILE` is set. A blank password from the selected source stops the container at start, unless `PFX_ALLOW_EMPTY_PASSWORD=true`. | required |
| `PFX_PASSWORD_FILE` | Path to a Docker secret holding that password. It wins over `PFX_PASSWORD`. | _(unset)_ |
| `PFX_ALLOW_EMPTY_PASSWORD` | Set to `true` to let a missing or blank output password through as the empty password, which leaves the private key in each PFX file unprotected. A usable password from the selected source still wins: the file when `PFX_PASSWORD_FILE` is set, `PFX_PASSWORD` otherwise. It never applies to the input password. | `false` |

The container refuses to start when no password is set, or when the password from the selected source, the file when `PFX_PASSWORD_FILE` is set and `PFX_PASSWORD` otherwise, is empty or blank, unless `PFX_ALLOW_EMPTY_PASSWORD=true` is set. Blank means empty or made only of characters Unicode marks as whitespace or default-ignorable, such as a space, a byte-order mark or a Hangul filler. U+0600 ARABIC NUMBER SIGN and U+FFF9 to U+FFFB are not blank. With the opt-out, a blank value from either variable counts as the empty password, and a WARN at start names the variable to fix.

A value that is not blank must also be one PKCS#12 can encode, or the container refuses to start, because such a value would produce bundles no consumer can open with the configured secret. Three kinds of value are refused this way. They are a character outside the Basic Multilingual Plane, such as U+13430, a byte sequence that is not valid UTF-8, and an embedded NUL.

The error `the resolved PFX password is empty or blank` ends with the fix for the variable that supplied the password. When `PFX_PASSWORD_FILE` is unset, `PFX_PASSWORD` is unset, empty or blank in the container's environment, so set it to a real password where your deployment sets it. When it is set, the file it names is blank, so write the password into that file, or unset `PFX_PASSWORD_FILE` and set a real `PFX_PASSWORD`.

`PFX_PASSWORD_FILE` reads a Docker secret, a Podman secret or any other mounted file, as [Secrets in files](https://github.com/cplieger/docs/blob/main/docs/hardening.md#secrets-in-files) shows. When `PFX_PASSWORD_FILE` and `PFX_PASSWORD` are both set, even to the empty string, the WARN `envx.secret.key_ignored` says `PFX_PASSWORD` is ignored, naming both variables and never a value, before the file is read, so it can precede a refusal of the file. With `PFX_ALLOW_EMPTY_PASSWORD=true`, a blank file draws its own WARN, which says to write the password into the file. A configured file never falls back to `PFX_PASSWORD`.

- A `PFX_PASSWORD_FILE` set to an empty or whitespace-only path stops the container at start, so remove the variable rather than blanking it. `INPUT_PFX_PASSWORD_FILE` is refused the same way.
- The file is read once, bounded at 1 MB, and used verbatim apart from at most one trailing line ending. Whitespace inside or around the password stays part of it.
- Leading or trailing whitespace draws a WARN on either channel, because every consumer must type that whitespace too.
- The path must already be in cleaned form and must not traverse. `/run/secrets/../secrets/pfx`, a redundant `//`, a `./` prefix and a trailing `/` are all refused.
- An unusable file stops the container at start, and `PFX_ALLOW_EMPTY_PASSWORD=true` does not change that. Unreadable, oversized and rejected-path files are all unusable.
- A blank file is refused exactly like a blank `PFX_PASSWORD`, so the opt-out means one thing however the secret arrives.

When `PFX_ALLOW_EMPTY_PASSWORD=true` lets a missing or blank password through, the generated PFX files protect the private key with an empty password, which is effectively no protection. It is not recommended.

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

## Output files

`OUTPUT_FORMATS`, `OUTPUT_LAYOUT`, `OUTPUT_LIFECYCLE` and `OUTPUT_FILE_MODE` decide which files cert-converter writes to `/output`, where it puts them, what happens to files it no longer produces, and who can read them. [Output files](output-files.md) explains each value.

## Bundle input

| Variable | Description | Default |
| --- | --- | --- |
| `INPUT_PFX_PASSWORD` | Password for PFX or P12 files under `/input`. Bundle input stays off while it and `INPUT_PFX_PASSWORD_FILE` are unset. Set but empty or blank while `INPUT_PFX_PASSWORD_FILE` is unset, it stops the container at start. | _(unset)_ |
| `INPUT_PFX_PASSWORD_FILE` | Path to a file holding that password | _(unset)_ |

While no input password is set, bundle input is off. `.pfx` and `.p12` files are ignored, and PEM pairs convert as always. With `INPUT_PFX_PASSWORD_FILE` unset, an empty `INPUT_PFX_PASSWORD=` stops the container at start, so remove the variable to keep bundle input off. A configured value must not be blank, as `PFX_PASSWORD` defines it, because the bundle's authenticity is checked against it, and `PFX_ALLOW_EMPTY_PASSWORD` does not change that. It must also meet the same encoding rules as `PFX_PASSWORD`. A bundle that fails to decode counts as a conversion failure.

`INPUT_PFX_PASSWORD_FILE` follows the precedence and reading rules of `PFX_PASSWORD_FILE`. It wins over `INPUT_PFX_PASSWORD`, is read once, is bounded at 1 MB and is used verbatim apart from at most one trailing line ending. An unusable file stops the container at start, and a blank file is refused like a blank `INPUT_PFX_PASSWORD`.

## Excluding paths

`INPUT_EXCLUDE_PATHS` is a comma-separated list of paths under `/input`, relative to the mount, that cert-converter must not convert. Use it when the mount also holds certificates that are not yours to convert, so no PFX bundle or PEM copy of their private keys is produced.

- A path naming a folder covers everything beneath it. A path naming a file covers that file.
- Excluding one spelling of a name never strands another, so excluding `site.crt` still lets a `site.pfx` beside it convert.
- Files cert-converter produced earlier for an excluded path become ordinary orphans, and [`OUTPUT_LIFECYCLE`](output-files.md#removing-old-output) decides them as it does when you switch a format off. `keep` is silent, `warn` reports them and `sync` removes them. Cleanup keeps working for every other source.
- An entry that is absolute, holds a `..` path component (even one that ends up back inside, such as `certs/../other`) or names the mount itself is reported by its position in the list and ignored. Such an entry also turns `OUTPUT_LIFECYCLE=sync` into `warn`, so a value cert-converter could only partly parse never authorizes a deletion.
- When every source found is excluded, the scan produces nothing and a WARN says so.

Do not use permissions to leave out a path. A path cert-converter cannot read counts as unreadable, which turns off cleanup for every scan and reports a standing warning. An excluded path leaves cleanup working.

## Scan cadence and size

`FALLBACK_SCAN_HOURS` sets the hours between full rechecks of `/input`. They catch any change the file watcher missed, for example on a network mount. The default is `6`.

- Only an explicit `0` or `false` turns it off. That stops rechecks on your cadence. cert-converter still rechecks the whole tree and refreshes its health marker at least once every 24 hours, so a missed renewal is converted late rather than never. Startup logs a WARN naming that delay.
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
| `ALLOWED_HOSTS` | Comma-separated `Host` names or IPs that port serves, such as `cert-converter,192.0.2.10`. List the name your scraper uses. Unset answers only requests the container sends to `localhost` or its own IP address, so a scraper must be listed. | _(unset)_ |

`METRICS_LISTEN_ADDR` is a listen address, a host and a port or a port alone such as `:9468`. While it is unset or empty, cert-converter opens no port.

- Leading and trailing spaces and invisible characters are removed, so `" :9468"` listens on `:9468`.
- The address is bound at startup, before the first scan. An address that is malformed or already taken stops the container with one error naming `METRICS_LISTEN_ADDR`, and cert-converter never falls back to another address. Once bound, a `serving metrics, healthz and readyz` record gives the address.
- `ALLOWED_HOSTS` lists the `Host` names the listener serves, and while it is unset the listener answers only requests the container sends to `localhost` or its own IP address. A request whose `Host` is not listed gets `403` with the code `host_not_allowed`, so a scraper or a prober must use a listed name. List the name your scraper puts in its target, such as the compose service name `cert-converter` for `cert-converter:9468`. The Docker health check runs `/cert-watcher health`, which reads a file and does not call this port, so it needs no entry.
- An entry no `Host` can match, such as one with a scheme, a path or a CIDR prefix, is ignored. A WARN at start names its position in the `positions` field, counting from 1, and the other entries still apply. A list with no usable entry left refuses every `Host` but requests the container sends to `localhost` or its own IP address.
- The listener answers `GET /metrics`, `GET /healthz` and `GET /readyz` with no login, so keep the port on your network. [Monitoring and alerts](monitoring.md) lists the series and what `/healthz` and `/readyz` answer.

## Logging

`LOG_LEVEL` sets the minimum log level, `debug`, `info`, `warn` or `error`, without regard to case. slog offsets such as `info+2` work too. An unrecognized value falls back to `info`. The log alert rules read an `info` record, so they need `info` or lower.

`debug` adds these records:

- the reason each source was skipped
- each deletion's own path
- each symlink to a folder, which the scan reaches under the folder's own path
- the file-watch events

A source is skipped because it is an orphan, unchanged or excluded, or a bundle while bundle input is off. It is also skipped when a higher-precedence sibling shadows it or its folder is unreadable.

## Volumes and file permissions

`/input` is the certificate folder, mounted read-only.

- A source is a PEM pair, which is `<name>.crt` with its private key as `<name>.key` in the same folder. Once a usable input password is set, through `INPUT_PFX_PASSWORD` or `INPUT_PFX_PASSWORD_FILE`, a `<name>.pfx` or `<name>.p12` bundle is a source too.
- When one name has both, the PEM pair wins and the bundle is skipped.
- Files with any other extension are ignored. A certbot folder of `fullchain.pem` and `privkey.pem` produces no output and logs `no certificate sources found under the input root`.
- The whole tree is searched to any depth, so every source under the mount is converted. To narrow it, mount the folder you want converted, or list the paths to skip in `INPUT_EXCLUDE_PATHS`.
- The folder and its files must be readable by the user in `user:`. Set `PUID` and `PGID` to the user and group that own the certificate files. Caddy writes each renewed certificate with mode `0600`, readable by its owner only, so a `chgrp` or `chmod` on the files is lost at the next renewal.

`/output` holds the converted files and, under the flat layout, the [ownership record](output-files.md#flat-ownership-record). It must be writable by the user in `user:`. File paths follow [`OUTPUT_LAYOUT`](output-files.md#output-formats-and-layout).

Mount the output folder itself at `/output`. A link there, even to a folder, stops the start with `required volume is a symbolic link; refusing to start`, because a link could move where the private keys are written. Each scan opens `/output` the same way, so a link put there after the start fails that scan and nothing is written through it. A link at `/input` is followed.

`/output` is a delivery folder: the apps that read the converted files reach it on purpose, so cert-converter never judges who can reach the folder or the folders below it, and never needs to own it. It judges only the files it writes. Each is written at the mode `OUTPUT_FILE_MODE` names, `0600` by default. When one is found wider than that mode allows, or its reach cannot be shown, cert-converter logs `a file cert-converter wrote in /output is not shown owner-only`, raises the `data_reach_wide` condition and keeps running. [File modes](output-files.md#file-modes) says how it reads each file and what it cannot see.

Create the host output folder before the first start, with write access for that user: owning it is the simplest way. With the default user, run `mkdir -p /path/to/converted/output && sudo chown 1000:1000 /path/to/converted/output`. If `.env` sets `PUID` and `PGID`, use those numbers. If `/output` is not writable, the startup log says so and every conversion fails.

Generated files are mode `0600` by default, cert-converter asks for mode `0750` on the folders it creates, and all are owned by that user. The app that reads them must then run as the same user or as a privileged process. Group membership is not enough, because mode `0600` gives the group no read access. With `OUTPUT_FILE_MODE=0640`, an app in the files' group can read them, and [File modes](output-files.md#file-modes) says which group that is.

## Commands

The binary is `cert-watcher`, and it takes one subcommand. The image supplies `watch` as its default command, so `docker compose up` needs nothing extra.

| Command | Description |
| --- | --- |
| `cert-watcher watch` | Starts the watcher. This is the image's default command |
| `cert-watcher health` | Checks the health marker and exits 0 or 1. The image's `HEALTHCHECK` runs it |

Any other arguments, and no arguments at all, print the usage and exit 2. Without that rule, `docker exec <container> /cert-watcher` would start a second watcher over the same `/input` and `/output` and clear the first one's health marker. Use `docker exec <container> /cert-watcher health` to read the marker, and leave the running watcher alone.
