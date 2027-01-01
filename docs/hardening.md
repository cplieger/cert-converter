# Security

This page covers what cert-converter exposes, how it treats the files it reads, how to protect the passwords and private keys, and a hardened compose profile. It is for readers who run it next to private keys they care about.

## What it exposes

cert-converter reads certificate sources from one mounted folder and writes converted files to another. It has no network listener unless `METRICS_LISTEN_ADDR` is set. That listener serves only `/metrics`, `/healthz` and `/readyz`, has no login, and belongs on a private network. It runs as a non-root user on a distroless base with no shell or package manager. Keep the `/input` mount read-only, as the quick start does.

## How it reads input

- The paths are fixed at `/input` and `/output` and cannot be changed with an environment variable.
- Every read is confined to `/input` through an `os.Root`, so a symlink planted in the input tree cannot redirect a read outside it.
- Each file is checked and read through the same handle, so it cannot be swapped between the check and the read. PEM inputs are capped at 10 MB.
- Malformed PEM or key input is rejected and logged, never converted.
- A private key is refused before Go's parser sees it when its structure declares more than 64 RSA prime factors or an RSA integer above 16384 bits. A small crafted file therefore cannot stall the scan on key precomputation.
- Every write goes to a temporary file that is then renamed into place.
- The two mounts must be separate trees. Identical or nested `/input` and `/output` roots are refused at scan time, compared by their underlying mount and path rather than by name. With PEM output on, an aliased tree would let cert-converter consume and overwrite its own files.

## Bundle input

PFX input is off until `INPUT_PFX_PASSWORD` is set, and that password must not be blank. A bundle's authenticity is checked against it before any certificate or key parsing happens. The password is therefore what stands between untrusted bytes and the parser. Decoding is budgeted per bundle and per scan, weighted by each bundle's declared key-derivation cost. A bundle that declares more work than the budget covers, or more than 64 embedded objects, is refused as a conversion failure. It cannot stall the scan.

## Passwords and private keys

`PFX_PASSWORD` is the only protection on the private key inside every generated `.pfx`. Set `PFX_PASSWORD_FILE` to the path of a mounted secret, so the value stays out of `docker inspect`. The file takes precedence over `PFX_PASSWORD`, and `INPUT_PFX_PASSWORD_FILE` does the same for the input password. [Secrets in files](https://github.com/cplieger/docs/blob/main/docs/hardening.md#secrets-in-files) shows the compose lines and the `.env` alternative.

A password file mounted under `/input` is not input. The watcher and the scanner skip that file itself without reading it or naming it in the logs, and a write to it does not start a scan. That covers the path configured at start and the file it resolved to then.

Other files beside it, for example a rotation tool's temporary file or a newly named secret directory, are watched like any file under `/input`. Their events are logged at debug level under their own names and can start a scan. Mount secrets outside `/input`, for example under `/run/secrets`, so no rotation activity reaches the watched tree.

`OUTPUT_FORMATS=pem` writes each private key as a plaintext `<name>.key` file with mode `0600`, or `0640` under `OUTPUT_FILE_MODE=0640`, where the files' group can read it too. A PFX file protects its key with `PFX_PASSWORD`, and a PEM key file has no such layer. Turn `pem` on only where the output mount itself is access-controlled. The `legacy` and `legacyrc2` encoding profiles weaken that protection, as [Configuration](configuration.md#encoding-profiles) explains.

## Hardened deployment

Add these lines to the quick start service. [Hardening a compose file](https://github.com/cplieger/docs/blob/main/docs/hardening.md) explains each setting.

```yaml
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
```

With `read_only: true`, cert-converter writes to two places. Converted files go to the `/output` mount. The health file goes to `/dev/shm`, which stays writable under a read-only root, so no tmpfs is needed. If `/dev/shm` cannot be written, as under `ipc: none`, the healthcheck passes and the startup log says so, while `/healthz` on the metrics listener still gives the true answer.

## What the image contains

The final image is `gcr.io/distroless/static-debian13:nonroot` with one static Go binary, built from the `golang` Alpine image. The binary links these modules:

- [software.sslmate.com/src/go-pkcs12](https://pkg.go.dev/software.sslmate.com/src/go-pkcs12)
- [github.com/fsnotify/fsnotify](https://github.com/fsnotify/fsnotify)
- [github.com/cplieger/go/filesafe](https://github.com/cplieger/go/tree/dev/core/filesafe), [envx](https://github.com/cplieger/go/tree/dev/core/envx), [health](https://github.com/cplieger/go/tree/dev/health), [httpserver](https://github.com/cplieger/go/tree/dev/httpserver), [measure](https://github.com/cplieger/go/tree/dev/measure), [textsafe](https://github.com/cplieger/go/tree/dev/core/textsafe), [slogx](https://github.com/cplieger/go/tree/dev/core/slogx) and [pathinside](https://github.com/cplieger/go/tree/dev/core/pathinside)
- [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) and [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys)

The license text of every bundled component is in the image under `/usr/share/licenses/`. Dependencies are updated automatically by [Renovate](https://github.com/renovatebot/renovate), and the base images are pinned by digest. Each image carries a signed SBOM and the build provenance Docker records. [Reading the software bill of materials](https://github.com/cplieger/docs/blob/main/docs/images.md#reading-the-software-bill-of-materials) and [Checking with the GitHub CLI](https://github.com/cplieger/docs/blob/main/docs/images.md#checking-with-the-github-cli) show how to check the SBOM.
