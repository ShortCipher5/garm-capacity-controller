# Offline retained-path conflict evidence

This optional bridge diagnostic compares a reviewed `dnsmasq-base` Debian
archive to a separately pinned **retained copy** of normalized dpkg records.
It never reads a live package database, resolves or opens any reported path,
reads conffile contents, runs package code, edits the target, or authorizes
an install. It is deliberately unwired to installer, controller, and CI
entrypoints. Continue using the existing review path for archive and retained
snapshot pins; this tool verifies exact bytes but does not establish who
captured the snapshot, what it covers, how current it is, or who approved it.

```sh
python3 -B report_conflicts.py REVIEWED.deb --sha256 ARCHIVE_HASH \
  --size ARCHIVE_BYTES --version EXACT_VERSION \
  --retained-snapshot RETAINED.json --snapshot-sha256 SNAPSHOT_HASH \
  --snapshot-size SNAPSHOT_BYTES
```

The snapshot is an explicitly normalized interchange format. There is no
live exporter in this change. Attribute records to the actual recorded
binary package and architecture, keeping architectures distinct. Use
`null` for an unavailable section; an empty list represents zero *supplied*
records, not a proof of exhaustive capture. Example shape:

```json
{
  "schema": "garm-retained-dpkg-path-evidence/v1",
  "status": [{"package":"dnsmasq-base","architecture":"amd64",
              "state":"config-files","version":"2.90-1"}],
  "ownership": [{"package":"dnsmasq-base","architecture":"amd64",
                 "path":"/usr/sbin/dnsmasq"}],
  "diversions": [{"path":"/usr/sbin/dnsmasq",
                  "destination":"/usr/sbin/dnsmasq.distrib","package":null}],
  "statoverride": [{"path":"/usr/sbin/dnsmasq"}],
  "conffiles": null
}
```

- `status` uses dpkg's package state word, not the complete Status field;
  only a `not-installed` record may omit its version with `null`.
- `ownership` carries names from the retained ownership lists; those names
  alone do not establish file type or even that the path currently exists.
  Repeated directory ownership is reported as a directory overlap, not
  deemed safe or declared a package collision. An exact package with a
  missing or incomplete installed state is identified as uncertain.
- `diversions` preserves both endpoints and the recorded owning package
  (`null` for a local entry). `statoverride` advertises only the recorded
  path, not the identities/modes or whether they are valid.
- A supplied `conffiles` row has `path`, `package`, `architecture`,
  `recorded_sha256` (independently retained reference bytes) and
  `observed_sha256` (independently retained observed bytes). Each digest can
  be `null` when unavailable. Never translate dpkg MD5 metadata into a
  SHA-256 claim, and do not collect live data through this CLI. Equality of
  two provided digests does not attest provenance or write safety.

The result lists exact matches, known records beneath a proposed file, and
diversion, override or conffile records on an implicit ancestor. It does
not infer replacement permission, topology, symlinks, the complete apt
solver plan, control behavior, trigger propagation, or resolved path/owner
state. No matches and no missing sections do **not** clear any launch or
package-effect gate. Malformed, ambiguous or unpinned inputs produce no
partial report. Input is limited to a 4 MiB snapshot, 24,000 records, the
archive inspector's limits, and 1,024 emitted findings with an explicit
total count and truncation flag.

Run the archive and conflict CLI fixtures together with
`python3 -B -m unittest -v test_inspect_deb.py test_report_conflicts.py`.
