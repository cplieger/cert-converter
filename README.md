# cert-converter

[![Image Size](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/cert-converter/badges/size.json)](https://github.com/cplieger/cert-converter/pkgs/container/cert-converter) [![Platforms](https://img.shields.io/badge/platforms-amd64%20%7C%20arm64-blue)](https://github.com/cplieger/cert-converter/pkgs/container/cert-converter) [![base: Distroless](https://img.shields.io/badge/base-Distroless_nonroot-4285F4?logo=google)](https://github.com/cplieger/cert-converter/blob/main/Dockerfile) [![Mutation](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/cplieger/cert-converter/badges/mutation.json)](https://github.com/cplieger/cert-converter/issues?q=label%3Agremlins-tracker) [![SBOM](https://img.shields.io/badge/SBOM-SPDX-1D4ED8)](https://github.com/cplieger/cert-converter/releases)

<!-- hub-overview BEGIN -->
cert-converter keeps PFX copies of your certificates current as they renew, for apps that accept only PFX. It does not request certificates, and it does not restart the app that reads the PFX file.

![The bundled Grafana dashboard showing outputs matching inputs, four certificates with no errors or warnings, the last scan six minutes ago and the next in six hours, and a table of each certificate with its state and when it was last converted](docs/images/header.png)

## What it does

cert-converter updates the PFX file your app reads each time its certificate renews.

- Writes a password-protected PFX file for each `<name>.crt` and `<name>.key` pair, with its issuing certificates and an RSA, ECDSA, Ed25519 or ML-DSA key.
- Converts again a few seconds after a renewal, and rechecks the whole folder every 6 hours by default.
- Can also turn `.pfx` and `.p12` bundles into PEM files, or write PEM copies beside the PFX files.
- Leaves a converted file untouched while it matches its certificate, key, password and `PFX_ENCODER`.

## Who it is for

cert-converter is built for people whose app takes only PFX, as some .NET apps, Windows tools and Synology services do. Their reverse proxy or certificate tool renews certificates as files. It reads `<name>.crt` and `<name>.key` pairs, as Caddy saves them, not Certbot's `fullchain.pem` and `privkey.pem`. It runs no command after a write, so your app must reread the PFX file or restart to use a renewed certificate.

You need Docker on `amd64` or `arm64`, with the certificate files readable by the container's user.

Consider [acme.sh](https://github.com/acmesh-official/acme.sh) if you want your certificate tool to write the PFX itself. Its `--to-pkcs12` command exports a certificate and key to a PFX file, and `--password` protects it.

cert-converter is free software under the GPL-3.0-or-later license.
<!-- hub-overview END -->

## Quick start

The image is on GitHub Container Registry and on Docker Hub as `cplieger/cert-converter`, for `amd64` and `arm64`. This is the [`compose.yaml`](compose.yaml) in this repository.

```yaml
services:
  cert-converter:
    image: ghcr.io/cplieger/cert-converter:latest
    container_name: cert-converter
    restart: unless-stopped
    # In .env, set PUID and PGID to the user and group that own the certificate files.
    # Create the output folder and run "sudo chown 1000:1000" on it, with those numbers, before the first start.
    user: "${PUID:-1000}:${PGID:-1000}"

    environment:
      # Put PFX_PASSWORD=<a password> in .env. The container does not start without one.
      # docker inspect shows this value. To use a secret file instead, see README "Security", then remove the PFX_PASSWORD entry below.
      PFX_PASSWORD: "${PFX_PASSWORD:-}"
      # When a certificate is gone, warn logs its converted files, sync deletes them, and keep leaves them without a log line.
      # Use sync only once /input holds every certificate you want converted.
      OUTPUT_LIFECYCLE: "${OUTPUT_LIFECYCLE:-warn}"
      PFX_ENCODER: "modern2023"  # modern2023, modern2026, legacy, or legacyrc2

    volumes:
      # The user above must be able to read this folder. See README "Quick start".
      - "/path/to/certificates:/input:ro"
      - "/path/to/converted/output:/output"
```

1. In `compose.yaml`, replace `/path/to/certificates` with your certificate folder and `/path/to/converted/output` with the folder the converted files should go to. With the official Caddy image, the certificate folder is `caddy/certificates` inside the folder you mount at Caddy's `/data`.
2. Create a file named `.env` beside `compose.yaml` with these lines. Set `PUID` and `PGID` to the user and group that own the certificate files.

   ```text
   PFX_PASSWORD=<the password the PFX files should carry>
   PUID=1000
   PGID=1000
   ```

   Caddy writes each renewed certificate readable by its owner only, so a `chmod` you make on the certificate files is lost at the next renewal.
3. Create the output folder and give it to that user with `mkdir -p /path/to/converted/output && sudo chown 1000:1000 /path/to/converted/output`, using your `PUID` and `PGID` in place of `1000`.
4. Run `docker compose up -d`.

Run `docker logs cert-converter`. You should see `wrote pfx` for each certificate, then `scan complete` with `failed=0`. If you see `no certificate sources found under the input root`, the mounted folder holds no `.crt` and `.key` pair.

## Configuration reference

Settings are environment variables, read when the container starts, so recreate the container after a change. [Configuration](docs/configuration.md) and [Output files](docs/output-files.md) explain each one in full.

| Variable | Description | Default |
| --- | --- | --- |
| `PFX_PASSWORD` | The one password every PFX file carries, needed unless `PFX_PASSWORD_FILE` is set. A blank password from the selected source stops the container at start, unless `PFX_ALLOW_EMPTY_PASSWORD=true`. | required |
| `PFX_PASSWORD_FILE` | Path to a Docker secret holding that password. It wins over `PFX_PASSWORD`. | _(unset)_ |
| `PFX_ALLOW_EMPTY_PASSWORD` | Set to `true` to let a missing or blank output password through as the empty password, which leaves the private key in each PFX file unprotected. A usable password from the selected source still wins: the file when `PFX_PASSWORD_FILE` is set, `PFX_PASSWORD` otherwise. It never applies to the input password. | `false` |
| `PFX_ENCODER` | PFX encryption: `modern2023` for current software, `modern2026` for apps built on OpenSSL 3.4.0 or later, `legacy` for older devices, `legacyrc2` as a last resort. | `modern2023` |
| `OUTPUT_FORMATS` | `pfx`, `pem` or `pfx,pem`. `pem` writes a `<name>.crt` and an unencrypted `<name>.key`. | `pfx` |
| `OUTPUT_LAYOUT` | `flat` names each output after its certificate's own folder, so `<issuer>/<site>/<site>.crt` becomes `<site>/<site>.pfx`. `mirror` copies the whole folder path from `/input`. | `flat` |
| `OUTPUT_LIFECYCLE` | What happens to output whose certificate is gone: `warn` logs it, `sync` deletes it, `keep` stays silent. | `warn` |
| `INPUT_PFX_PASSWORD` | Password for PFX or P12 files under `/input`. Bundle input stays off while it and `INPUT_PFX_PASSWORD_FILE` are unset. Set but empty or blank while `INPUT_PFX_PASSWORD_FILE` is unset, it stops the container at start. | _(unset)_ |
| `INPUT_EXCLUDE_PATHS` | Comma-separated paths under `/input` to leave unconverted. | _(unset)_ |
| `FALLBACK_SCAN_HOURS` | Hours between full rechecks of `/input`, which catch changes the file watch missed. `0`, `false` and values above `24` mean one recheck every 24 hours. | `6` |
| `METRICS_LISTEN_ADDR` | Address for a Prometheus metrics page, `/healthz` and `/readyz`, for example `:9468`. Empty opens no port. | _(unset)_ |
| `ALLOWED_HOSTS` | Comma-separated `Host` names or IPs that port serves, such as `cert-converter,192.0.2.10`. List the name your scraper uses. Unset answers only requests the container sends to `localhost` or its own IP address, so a scraper must be listed. | _(unset)_ |
| `LOG_LEVEL` | `debug`, `info`, `warn` or `error`. The log alert rules need `info`. | `info` |

`INPUT_PFX_PASSWORD_FILE` and `MAX_SCAN_ENTRIES` are in [Configuration](docs/configuration.md), and `OUTPUT_FILE_MODE` is in [Output files](docs/output-files.md#file-modes).

| Mount | Description |
| --- | --- |
| `/input` | Certificate folder, read-only and searched to any depth. Must be readable by the container's user. |
| `/output` | Converted files. Must be writable by the container's user. |

Converted files are written at mode `0600` by default, so where the filesystem enforces modes only the container's user can read them, and the app that reads them must run as that user or as root. `OUTPUT_FILE_MODE=0640` lets an app in the files' group read them too. cert-converter warns when it finds one wider than its mode allows. The container opens no port unless you set `METRICS_LISTEN_ADDR`.

## Security

cert-converter opens no network port unless you set `METRICS_LISTEN_ADDR`. That port has no login, so keep it on your network. It runs as a non-root user on an image with no shell. Keep the `/input` mount read-only.

`PFX_PASSWORD` is the only protection on the private key inside each PFX file. A value in `.env` or `environment:` is visible to anyone who can run `docker inspect`. To keep it out, mount a [Docker secret](https://github.com/cplieger/docs/blob/main/docs/hardening.md#secrets-in-files) and set `PFX_PASSWORD_FILE` to its path inside the container. Then remove the `PFX_PASSWORD` entry from `environment:` and the value from `.env`: an empty `PFX_PASSWORD` beside the file is ignored, and the container logs a warning naming it at every start.

With `OUTPUT_FORMATS` set to `pem`, each private key is written as a plain `.key` file, so turn it on only where the output folder is access-controlled. The `legacyrc2` profile uses 40-bit RC2, which can be broken by trying every key, so keep it for a device that accepts nothing else.

[Security](docs/hardening.md) covers the hardened compose settings, the limits on input files and what the image contains.

## Troubleshooting

The image's Docker healthcheck runs `/cert-watcher health` every 30 seconds. It passes when the last scan read `/input` with no failed conversion and no name collision. That scan must also have ended within the last three recheck intervals, 18 hours on the 6-hour default. Otherwise the container is unhealthy until the next clean scan. Docker does not restart an unhealthy container by itself, and an unhealthy container notifies nobody. [Monitoring and alerts](docs/monitoring.md) says what does.

- `refusing to start` in the log means a mount is missing, the container's user cannot open it, or `/output` is a link. The `remediation` field names the fix.
- `the resolved PFX password is empty or blank` means the password is missing, empty, or made only of whitespace or default-ignorable characters such as a byte-order mark. The message ends with the fix, and [Passwords](docs/configuration.md#passwords) explains both sources.
- `the output volume is not writable by the running UID` means the output folder is not writable, and the `remediation` field names why. Most often the folder does not belong to the container's user, so run the `chown` from Quick start step 3 with your `PUID` and `PGID`.
- `output name collision` means two certificate folders share a name. Rename one, or set `OUTPUT_LAYOUT=mirror`.

[How cert-converter works](docs/how-it-works.md#health) gives that window for every cadence and lists the conditions that leave health unchanged.

## Monitoring

cert-converter writes one `scan complete` record to its log after every scan. Set `METRICS_LISTEN_ADDR` and it also serves a Prometheus metrics page. Alert rules for Prometheus and for Loki ship in [`alerts/`](alerts/). Load one of the two files. A Grafana dashboard ships as [`grafana-dashboard.json`](grafana-dashboard.json) and needs Grafana 13.2 or newer. The image has a Docker healthcheck, and [Knowing the app is alive](docs/monitoring.md#knowing-the-app-is-alive) says what it proves and who is told. [Monitoring and alerts](docs/monitoring.md) lists the metrics and the rules.

## Documentation

- [Configuration](docs/configuration.md) explains all but the output-file settings, both mounts and who can read the files.
- [Output files](docs/output-files.md) covers formats, layout, cleanup, ownership record and file modes.
- [How cert-converter works](docs/how-it-works.md) covers watching, output naming, cleanup and health.
- [Security](docs/hardening.md) covers hardening, input limits and what the image contains.
- [Monitoring and alerts](docs/monitoring.md) lists metrics, dashboard and alert rules.
- [Scan counts](docs/scan-counts.md) explains per-source series and the `scan complete` record, for reading them closely.
- [Alert details](docs/alert-reference.md) gives alert windows and each rule, for tuning them.

## Credits

cert-converter writes PFX files with [go-pkcs12](https://pkg.go.dev/software.sslmate.com/src/go-pkcs12) by SSLMate and watches folders with [fsnotify](https://github.com/fsnotify/fsnotify).

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Disclaimer

This project is built with care and follows security best practices, but it is intended for personal / self-hosted use. No guarantees of fitness for production environments. Use at your own risk.

This project was built with AI assistance. The human maintainer defines architecture, supervises implementation, and makes all final decisions.

## License

GPL-3.0-or-later. See [LICENSE](LICENSE). The image carries the license text of every bundled component under `/usr/share/licenses/`.
