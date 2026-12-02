# Compare authenticated Debian index evidence

This source-only adapter is a pure consistency bridge after a future independent
authentication stage. It has no CLI, file or network access, decompressor,
signature executor, package extraction, installation, legacy assembler or
preflight integration. The fixture instances are not real signed metadata.

## Caller trust boundary

The caller must independently pin and verify the original lock bytes before
decoding them. The same caller (or a trusted in-process verifier) obtains and
authenticates the matching Debian InRelease and exact compressed Packages
materials, under a separately approved, suite-scoped trust policy. It then
constructs `AuthenticatedSuiteIndex` instances. They are ordinary immutable
Python records, not attestations or capabilities. The types enforce a data
boundary, not authenticity. Never construct or populate these records directly
from a user-supplied lock, a request, a JSON receipt, a signature-looking file,
or unverified metadata.

- Archive and snapshot reflect the independently verified source selection.
  The codename and Date/Valid-Until come from authenticated Release fields;
  do not derive a codename from a moving Suite alias. The upstream verifier
  also checks the signed Origin, appropriate component and architecture,
  independent keyring and signer policy, and handling of historical dates.
- InRelease and keyring pins reflect measured bytes. Signers are actual
  independently authorized and successfully verified primary fingerprints
  (including verified authorized signing-subkey bindings).
- The signed index path and byte pin come from one unambiguous SHA256
  declaration in authenticated Release text. The compressed index measurement
  must correspond to exactly the same bytes used for complete, bounded
  decompression and stanza parsing. The verifier must refuse duplicate
  control fields and ambiguous values before populating rows. Do not
  pre-filter or deduplicate rows, and do not supply a second index or a lock's
  rows as parser output. Preserve Source absence as null, not an empty field.

The bridge consumes all three matching suite records, even when no payload
is selected from one suite. It compares the exact scope, signer/keyring,
Release dates, InRelease and both declared/measured index pins. It selects
each exact binary name, version and architecture only from its locked
suite. An exact repeated identity in that suite is ambiguous even when the
repeated stanzas are byte-identical. It compares normalized Debian Source
name/version, exact Filename, Size and SHA256 against the decoded lock.
See [Debian Policy on Source](https://www.debian.org/doc/debian-policy/ch-controlfields.html#source).

Every matched package is returned in lock order with its source and index pin,
or the entire call is refused. The tuple can feed a separate offline byte
validator that checks each actual .deb against its exact SHA256 and size; this
bridge has not seen those bytes. A match is not a dependency closure, approval,
freshness check, CA or image creation, boot qualification, or release sign-off.
Apply declared timing only after authenticating the timestamps, using separately
reviewed release policy and UTC input. Do not wire this bridge into production
before the independent authenticated producer and subsequent payload/qualification
gates exist.

Run offline checks:

    python3 -B -m unittest discover -s deploy/runtime/protected-guest -p 'test_debian_index_compare.py' -v
