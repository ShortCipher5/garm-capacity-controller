# Offline Debian suite evidence producer (signature adapter required)

`debian_suite_evidence.py` composes pinned, cooled Debian material and an
independently trusted, in-process signature adapter into the existing
`AuthenticatedSuiteIndex` shape. It does not choose or execute a signature
binary, acquire files, interpret input paths, install packages, grant release
eligibility, write storage, or connect to the offline assembler. It has no
default trust root or Boolean proof input.

## Boundary and refused cases

- Operators must obtain the exact SHA-256 of the raw lock and supply three
  independently reviewed scope records. Each binds the requested archive,
  codename, snapshot, **effective immutable snapshot identity** (not just the
  echoed URL date after redirects), independently pinned keyring bytes, and
  full allowlisted primary fingerprints. The cooled artifact collector must
  independently retain and validate how it reached that effective identity;
  this code compares two already controlled values and does not attest a URL.
  The expected digest and authority cannot be copied from unchecked lock data.
- Stage reviewed raw materials externally under trusted, private directory
  ancestors. Copy exact byte values to this API. It measures the independently
  pinned keyring plus the reviewed InRelease and compressed Packages archive
  bytes before invoking the trust boundary. It supplies an explicit UTC
  reference time plus the allowed signature-creation interval (declared Release
  Date through the locked snapshot, both inclusive); a separately set snapshot
  age cap cannot override authenticated suite expiry. Historical replay with
  a historical reference time is not approval at current production time.
- Only a separately reviewed adapter may construct `VerifiedCleartext`. It
  must verify the exact given InRelease bytes using exactly the supplied
  reviewed keyring bytes, suitable independent cryptographic policy and
  explicit certificate/signature validity reference time; apply the inclusive
  signature-creation window; verify signing-subkey bindings and revocation;
  and return the exact authenticated cleartext and full primary fingerprints,
  not signing-subkey IDs, user IDs or diagnostics. Do not turn a metadata
  document or the expected lock's signers into a result. All required primaries
  must be present and every returned signer must be independently allowed.
- Only after that boundary does the producer interpret Release or index text.
  It requires signed Origin, stable codename (not moving Suite), correct binary
  architecture and component, exact Date/Valid-Until, and an unambiguous signed
  SHA256 stanza for the exact Packages path. Compressed measured bytes must also
  match its reviewed size and hash. The XZ stream is bounded by input/output
  and codec-memory limits; truncated, extra stream data and malformed Deb822
  are refused. Case-insensitive duplicate fields, folded simple fields and
  unbounded lines/rows are refused. It emits complete rows without dropping
  duplicate package identities, so the comparator can refuse ambiguity.
- Use `match_package_inputs` separately to select exact locked binary/source
  rows, then verify each actual package file hash/size in a separately
  reviewed stage. This module does not handle actual .deb files, dependency
  resolution, CA creation or installed qualification.

## What a real process adapter still needs

An independently approved executable/version, trusted host loader/dependencies
and independently pinned cryptographic policy. Require a fixed absolute
executable on that host, no PATH or shell invocation, no ambient keyrings,
agent, environment or network, isolated private input/output handles, explicit
time bounds, bounded stdout/stderr, independent read limits, process timeout
and fail-closed cleanup. Validate actual primary-fingerprint output semantics
including signing subkeys on the exact installed version. Reject unsupported
options or unverifiable output; do not infer authenticity from local digests.

The local `sqv` 1.3.0 supports signature-creation time bounds and a policy
date, but not explicit certificate-validity reference time. The [Debian sqv
1.5.0 manual](https://manpages.debian.org/unstable/sqv/sqv.1.en.html) documents
`--time`; the installed 1.3.0 is not treated as interchangeable or accepted by
a hidden fallback. This change ships no OpenPGP process adapter and does not
claim cryptographic verification. The tests exercise the evidence boundary
with synthetic, separately specified trust fixtures. See
DEBIAN-SIGNATURE-ADAPTER.md for the probed verifier inventory and the exact
missing executable, reference-time capability and keyring requirements.

    python3 -B -m unittest discover -s deploy/runtime/protected-guest -p 'test_debian_suite_evidence.py' -v
