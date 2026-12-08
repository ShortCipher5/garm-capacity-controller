# Offline Debian bridge archive declarations

This is a **read-only evidence tool**, not an installer, a zero-trigger
check, or release authority. Supply an independently authenticated
`dnsmasq-base` amd64 Debian archive and the exact byte length, SHA-256
and binary version from the reviewed Debian record. Continue using the
existing signature/suite/package verification path to obtain those pins;
this scanner does not authenticate repository signatures or accept its own
output as a source of trust.

```sh
python3 -B inspect_deb.py REVIEWED.deb --sha256 EXACT_HASH \
  --size EXACT_SIZE --version EXACT_BINARY_VERSION
```

It positional-reads one unchanged protected read-only descriptor, verifies
its whole-archive hash, and parses in memory: no extraction, mount, subprocess,
dpkg, or apt. It reuses the prior exact Package/Version/Architecture gate.
Output contains bounded names, types, modes, UID/GID, lengths and digests,
not script bodies or payload bytes. It separately lists declared control
entries, maintainer scripts, trigger action/name pairs in declared order,
and intended payload archive paths. A missing `triggers` entry only means
there were no explicit declarations in this archive, not no host activation.

The first supported structural profile is strict, ordered Debian 2.0 ar with
`control.tar.xz` and `data.tar.xz`, one integrity-checked XZ stream each,
and simple ustar/GNU-octal headers containing only regular files/directories.
Raw path and POSIX prefix NUL padding must be zero, the raw link slot must
be all zero, and the GNU repurposed prefix/tail area must be all zero.
The sanitized path must match the library parse; modes outside 0000–0777
and malformed ar numeric framing are refused.
The tool limits input to 64 MiB, expanded control to 1 MiB (inherited exact-control gate), expanded data
to 128 MiB, the manifest control file to 64 KiB, the control XZ decoder to
32 MiB of workspace, controls to 32 entries and payload to 2,048 entries. Unknown
controls, long-name/PAX/sparse/link/special records, alternate compression,
duplicate or ambiguous names, malformed padding/terminators and archive
extensions are deliberately refused even where Debian supports more. See
[Debian package format](https://manpages.debian.org/trixie/dpkg-dev/deb.5.en.html)
and [trigger declarations](https://manpages.debian.org/trixie/dpkg-dev/deb-triggers.5.en.html).
No authentic production archive was admitted or proved compatible here.

Payload names are not resolved host paths. The scanner cannot account for
diversions, installed ownership, configuration replacement, symlink traversal,
trigger interests already on the target, shell/loader/runtime effects or
any transitive journal work. Separately signed target image, resolved
path/effect manifest and immutable runtime/trigger custody remain mandatory
before any mutation. No general suppression, recovery, or authority is added.

Run the synthetic fixtures with `python3 -B -m unittest -v test_inspect_deb.py`.
