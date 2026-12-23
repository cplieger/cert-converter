# Output files

This page covers the format and layout of the files cert-converter writes to `/output`, when they are removed, the ownership record and the file modes. It is for readers who change the output settings or turn on `OUTPUT_LIFECYCLE=sync`.

## Output formats and layout

`OUTPUT_FORMATS` is a comma-separated list, and every format in it is kept current for every source. The default is `pfx`.

- `pfx` writes a PKCS#12 bundle for each certificate.
- `pem` writes a `<name>.crt` and `<name>.key` pair. A PEM source is copied verbatim, and a bundle source is decoded and written as PEM. The `.key` file is a plaintext private key on disk. [Security](hardening.md#passwords-and-private-keys) explains when to turn it on.
- An unrecognized entry is ignored with a WARN, whose `count` field gives how many and whose `positions` field lists them from 1. A value with no usable entry falls back to the default.
- An invalid value also forces `OUTPUT_LIFECYCLE=warn`, so a typo can never enable deletion under a format set you did not choose.
- Switching a format off leaves its old files in place under `warn` and `keep`. Under `sync` they are removed, because setting `OUTPUT_FORMATS` explicitly states that the remaining set is complete.

`OUTPUT_LAYOUT` decides where files land under `/output`.

- `flat`, the default, names each output after the certificate's own folder. `<issuer>/<site>/<site>.crt` becomes `<site>/<site>.pfx`, so the paths your apps mount never contain the issuing CA's folder, and a change of issuer is invisible to them.
- `mirror` reproduces each source's full path under `/input`.
- Two sources that map to one flat output name are a collision. None of them is converted, an ERROR names the shared name, the number of claimants and a sample of them, and the container stays unhealthy. Rename one source folder, or set `mirror`. The collision holds across a restart, as [the ownership record](#flat-ownership-record) explains.
- An unrecognized value uses the default and forces `OUTPUT_LIFECYCLE=warn`.
- Under `sync`, files laid out for the other layout are removed only when `OUTPUT_LAYOUT` is set explicitly. While it is unset they are kept and reported, so an image upgrade never deletes a tree your apps still mount.

## Removing old output

`OUTPUT_LIFECYCLE` decides what happens to output files cert-converter no longer produces. That happens when the source left `/input`, when `INPUT_EXCLUDE_PATHS` now covers it, or when a format or layout you changed no longer emits it. For a PEM pair, the source is gone only when both the certificate and the private key are gone.

- `warn`, the default, logs those files, counts them in `cert_converter_last_scan_unmatched_outputs` and leaves them in place.
- `sync` deletes them so `/output` tracks `/input`, after a recheck 30 seconds later confirms the source is still gone. Under the flat layout that recheck reads `/input` again from the start.
- `keep` is silent and never deletes.
- An unrecognized value logs a WARN and uses `warn`.

Only `sync` ever deletes anything, and it removes only files in cert-converter's own output shape, never a folder. It deletes nothing unless the scan proves it read `/input` completely. That proof needs at least one source found, a walk that finished within `MAX_SCAN_ENTRIES`, and no unreadable path, unresolvable symlink, conversion failure or output-name collision. A scan without that proof logs `orphan removal is disabled for this scan` and removes nothing, so a broken or empty mount is never read as "every certificate was deleted". Every scan that deletes something logs a WARN with the count and a sample of the paths.

A symlink is unresolvable when it leaves `/input`, loops, or is absolute, even one naming a path inside `/input`. An unresolvable symlink named like a bundle counts as an unreadable bundle and stops removal. That does not apply while bundle input is off or a PEM pair of the same name shadows the link. In both cases cert-converter never reads the link.

An unresolvable symlink named like a certificate or key stops removal only when it is read with its pair and counts as an unreadable path. Otherwise `sync` keeps the outputs of every input cert-converter has seen behind the link, after a restart too. A WARN names the link while it hides one.

An output whose `<name>.key` is still present is kept and reported by its own WARN. A half-written or half-deleted pair does not prove the certificate is gone. Finish the change under `/input` by adding the matching `<name>.crt` or removing the leftover `<name>.key`, and the next scan removes the output. A `<name>.key` symlink cert-converter cannot resolve keeps the output too, because it may still lead to a private key.

A relative source or key symlink whose target does not exist inside `/input` counts as deleted. Under `sync` its outputs go as a deleted source's do. A WARN with `condition=dangling_source_link` names the link and its target when it appears and once after each restart. A `standing condition cleared` record follows once the link is fixed or removed. An absolute symlink is unresolvable whether or not its target exists, so make links under `/input` relative.

A folder, or anything else that is not a regular file, at a source or key name does not count as deleted. It counts as an unreadable path, keeps its outputs, stops removal and draws a WARN until you replace it with a regular file.

## Flat ownership record

Under `OUTPUT_LAYOUT=flat`, cert-converter keeps a small record at `/output/.cert-converter-claims.json`. For each output name it lists the inputs that claim the name and the input whose conversion wrote the current outputs. It holds paths under `/input` and no key material, is written at the mode `OUTPUT_FILE_MODE` names, and changes only when a claim or an owner does.

The record carries two things across a restart. A name collision stays a collision while one of its inputs is out of reach. The restarted process therefore never publishes the other input under the shared name. Under `sync`, an output whose source is gone is removed only once a scan has reached the input that wrote it. That scan must find the input gone, no longer claiming the name, or covered by `INPUT_EXCLUDE_PATHS`.

An output whose input sits behind an unreadable folder or an unresolvable symlink is kept. Outputs of a format you switched off, or laid out for another `OUTPUT_LAYOUT`, are removed as before. That removal rests on the setting, not on a source being gone.

- Deleting the file is safe. The next scan rebuilds it. When `/output` already holds outputs, a WARN with `condition=claims_rebuilt` says that an output whose input that scan cannot reach is not protected during it.
- A file cert-converter cannot use draws one WARN with `condition=claims_unreadable` at start. That covers a file that is unreadable, damaged, too large, from an unknown version or not a regular file. The process then starts from an empty record and replaces the file at the next change. As with a deleted file, an output whose input that scan cannot reach is not protected during it.
- A failed write draws a standing WARN with `condition=claims_unwritable`. The running process keeps using its record in memory and retries at the next scan. A restart before a write succeeds forgets which input owns each output.
- None of these affects health or a scan count.
- The file is never removed, counted or reported as an output, and apps that read `/output` can ignore it.
- `OUTPUT_LAYOUT=mirror` writes no record and leaves an existing one untouched, because a mirrored output's path already names its source.

## File modes

cert-converter writes every file in `/output`, the ownership record included, at the mode `OUTPUT_FILE_MODE` names, with the access-control entries it would inherit dropped where the filesystem allows:

| `OUTPUT_FILE_MODE` | Who can read the files |
| --- | --- |
| `0600` | Only the owner, the user in `user:`. This is the default. |
| `0640` | The owner and the files' group. |

- Set it under `environment:` in `compose.yaml`, such as `OUTPUT_FILE_MODE: "0640"`. A line only in `.env` does not reach the container.
- A file's group is the group in `user:`, or the folder's group when the folder has the setgid bit.
- The app that reads the files must also be able to enter each folder above them. cert-converter asks for mode `0750` on the folders it creates, which lets their group in, and `/output` itself is yours to open.
- Under `0640`, the files' own group is what the mode allows, so the check below reports only access beyond it.
- An empty value means `0600`. Any other value, another spelling of the same number included, logs `unknown OUTPUT_FILE_MODE, using the default` and keeps `0600`.
- A new mode applies to each file the next time cert-converter writes it, such as after a renewal. To apply it at once, set the files already in `/output` to the new mode yourself.

cert-converter reads each file's reach, who besides its owner can open it, access-control entries included:

- at each write, from the file it just wrote;
- at each scan, from every file of its shape it finds in `/output` and does not write again, an orphan the lifecycle keeps included, opened without following a link. A file the container's user does not own is not cert-converter's: someone with write access to the folder replaced it, so its reach is not reported, and its content is still checked like any other;
- at the start, before the first scan, from the write probe: what a new file at the `/output` root would get. The first scan that runs to the end replaces that prediction with its own readings.

A scan that lists the whole of `/output` drops the reading of a file it no longer finds. When any file reads wider than its mode allows, or its reach cannot be shown, cert-converter logs one standing WARN, `a file cert-converter wrote in /output is not shown owner-only`, with `condition=data_reach_wide`. It carries the widest `grant` beyond what the mode allows, that file's whole `reach`, the number of such `files` and the `first` one, relative to `/output`. Until a scan has listed the whole of `/output`, the probe's prediction counts too: while it is the widest reading, `grant` and `reach` are the probe's and there is no `first`. It is logged again when the grant changes, at Debug while it holds, and a `standing condition cleared` record follows once every file reads within its mode or is gone. Each file that reads wider than its mode allows is logged at Debug. A scan that cannot read a file keeps its last reading. cert-converter never changes the mode of a file it finds, and a file it writes again, for example after a renewal, lands at the configured mode.

Folders below `/output` are part of what is delivered, and their access is yours. A link at any of them is still refused, because a link could move where a private key is written.

Three known limits:

1. A new file has a short window after it is created, before its access list is rewritten, in which a principal that inherits access can open it.
2. A file's reach is read once, from the file itself, before it is published or when a scan finds it. Whoever can change that file's access list, such as its owner or a holder of `WRITE_ACL` on it, can widen it after the reading, until the next scan reads it again.
3. On a share that does not enforce file modes, such as SMB or an NFS client mount, every file reads unproven for good. That is the condition at warning level, with no shipped alert, and cert-converter keeps running.
