# Candidate Debian guest input lock (not release evidence)

The standalone decoder accepts UTF-8 JSON bytes and returns immutable
structured **pins to verify**, not authenticated data. It never reads a file,
consults the clock, verifies a signature, downloads a package, resolves
dependencies, runs package scripts, builds an image, or allows deployment. It
is not called by the assembler or its preflight. No real lock, snapshot date,
release policy, trust root, credential or approved artifact is supplied here.

## V1 scope and fields

- Top-level exact fields: `schema` = `protected-guest-debian-inputs-v1`,
  `distribution` = `debian`, `architecture` = `amd64`, `snapshot` (one explicit
  UTC snapshot date), `suites` and `packages`. No mutable suite aliases.
- Suites must be in this order: `trixie` and `trixie-updates` in the
  `debian` archive; `trixie-security` in `debian-security`. Each record
  declares `name`, `archive`, `release_date`, `valid_until`,
  `inrelease`, `keyring`, `required_signer_fingerprints`, and
  `packages_index`. Dates use `YYYY-MM-DDTHH:MM:SSZ`. Only the base suite
  may declare `valid_until: null`. Declared release dates must not be after
  the snapshot, and declared expiry must be strictly after the snapshot.
  InRelease, keyring and compressed Packages pins contain SHA-256 and byte
  length. `packages_index` additionally names the exact InRelease SHA256
  field path `main/binary-amd64/Packages.xz`. Every signer listed is required
  by the downstream checking contract; values are sorted unique uppercase
  full OpenPGP v4 primary fingerprints, not short key IDs or a trust source.
- Package rows contain `name`, `version`, `architecture`, `source_name`,
  `source_version`, `suite`, `filename`, `sha256` and `size`. One
  binary version and architecture per package name, sorted by name. Binary
  architecture is literally `amd64` or `all` as listed in that suite's
  amd64 index. The sole package source is the linked suite, never a fallback
  from another suite or an arbitrary URL. The relative archive filename is
  constrained to this suite's main pool and conventional Debian source
  directory/binary basename (including architecture and version without
  epoch). The pool prefix is the first four available characters for a
  source beginning with `lib` (including exact `lib`), otherwise the first
  character. This intentionally supports only canonical Debian filenames and a
  bounded subset of Debian versions, not arbitrary repositories or multiarch.
  Source names/versions are explicit because a binary rebuild can differ
  from its source version. Binary dependency closure still needs separate
  verification against the exact reviewed base root filesystem.
- JSON object key order/whitespace is immaterial to the decoded value. Review
  and pin the **original exact bytes**; reserialization is not a substitute.
  Duplicate fields, unknown fields, duplicate/out-of-order rows, unsupported
  paths, nonintegers and oversized inputs are refused. The lock cannot assert
  verification, freshness, eligibility or approval.

## Future authenticated handoff (not implemented here)

1. Obtain the exact lock SHA-256 and independently approved Debian keyring
   digests and suite-scoped signer policy separately from the lock and package
   material. Check the lock digest before interpreting candidate pins. Do
   not use the lock's fingerprints to expand trust. Select the requested
   historical snapshot only from its explicit pin; never fall back to a
   moving mirror or default system APT trust.
2. From those pinned snapshot archive roots, stage the exact
   `dists/<suite>/InRelease` and pinned keyring bytes. A future separate verifier
   must compare their byte lengths and SHA-256, verify the cleartext signature
   under the independent keys and acceptable time policy, and prove each
   required primary signer (including any authorized signing-subkey binding).
   Compare authenticated origin, codename, components, architecture, Date and
   Valid-Until to the reviewed expectation; missing, conflicting or ambiguous
   expected metadata is a refusal. Do not parse unauthenticated bytes as Release metadata.
3. Require the unique expected SHA256 entry for the exact Packages path in
   authenticated Release contents, and match both length and hash to the
   lock and compressed index bytes before bounded decompression. Read the
   signed-index stanza for each locked package from its declared suite.
   Require one unambiguous candidate matching the exact binary name,
   version, architecture, Filename, Size and SHA256. Compare its Source
   record too: an omitted Source means the binary name and version, and a
   Source without version means the binary version. Never satisfy a missing
   stanza with byte-identical contents from a different suite. Check each
   exact `.deb` length and hash before any separately reviewed staging.
4. `assess_declared_timing` accepts an explicit UTC review time and positive
   maximum snapshot age supplied by the caller. It reports a future or
   too-old snapshot and suite expirations separately. The age limit is
   inclusive; suite expiration is exclusive. Apply this check only as a
   policy input after independently authenticating each suite's signed
   release and expiry dates. Snapshot age is separate from suite expiry
   and cannot override it. A successful historical or fixture check may
   explain reproducibility, but cannot extend archive validity or make old
   packages eligible for a new release. Independent lifecycle,
   current security/support, full dependency closure, CA generation,
   reproducible byte/build evidence and actual installed boot qualification
   are separate decisions. Never disable signature or expiry checks globally.

References: [Debian snapshot archives](https://snapshot.debian.org/),
[apt-secure](https://manpages.debian.org/trixie/apt/apt-secure.8.en.html),
[Debian package control fields](https://www.debian.org/doc/debian-policy/ch-controlfields.html),
[DAK poolify](https://ftp-team.pages.debian.net/dak/docs/_modules/daklib/utils.html#poolify).

Source-only tests:

    python3 -B -m unittest discover -s deploy/runtime/protected-guest -p 'test_debian_input_lock.py' -v
