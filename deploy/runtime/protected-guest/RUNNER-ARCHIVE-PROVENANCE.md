# Protected runner input provenance gate (off)

This optional offline verifier checks the original Linux x64 GitHub Actions
runner release tarball and feeds that same held archive into the existing
assembly-v3 preflight. It does not admit an image, install or run a runner, or
authorize production writes. The existing unsigned preflight is unchanged as a
diagnostic; its success must not be promoted to signed release readiness.

## Exact archive route

The independent build review must pin the raw archive size/SHA-256, the official
provenance bundle for that exact subject, trusted Sigstore root, and exact
verified GitHub CLI bytes. Freeze the original source ref and commit and the
signing workflow path and commit; do not derive them from the bundle itself.
The external worker is disposable, secret-free, unprivileged and networkless,
with immutable read-only input mounts and an independent deadline/teardown.
The checked Go toolchain, Debian input closure and signer review, stage-v3
lock, assembly source/lock and exact output image hashes remain separate
prerequisites. The candidate verifier cannot bootstrap by trusting code or
dependencies it is itself meant to verify.

The GitHub release at v2.338.2 lists checksums and archives. Its exact source
workflow computes and checks Linux package hashes and uploads release assets;
the explicit build-provenance step instead signs the pushed **OCI digest**.
No bundle for the raw Linux x64 tarball was obtained or verified. The release
hash and the OCI attestation are not interchangeable. The gate requires the
official source repository numeric ID, pinned signer/workflow and source
revision, and a single authenticated subject naming the expected raw archive
and SHA-256. Until these are independently supplied and exercised, it refuses.

- [Official v2.338.2 workflow](https://github.com/actions/runner/blob/d1eb12d4b115c301201de27d667284e1a80f2ab5/.github/workflows/release.yml)
- [GitHub offline verification and numeric repository ID](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/verify-attestations-offline)
- [GitHub CLI verification policy flags](https://cli.github.com/manual/gh_attestation_verify)

## Separate representation/signing route

If the original archive has no admissible vendor bundle, a separately reviewed
protected build can adopt a vendor-attested immutable OCI *input* as a new
representation, or an independently reproducible, first-party signed image as
a separate policy decision. That would require its own exact input path,
manifest/layer or runner-source custody, reviewed transformations, and image
signer. An OCI subject must not be reused as evidence about extracted or
repackaged tar bytes. A first-party signature cannot assert original vendor
archive authorship. Neither route is implemented as a fallback here.

No satisfied gate establishes runner boot or deployment authority. Any future
consumer of the image must hold/reverify the same checked bytes through its
own separately qualified admission protocol.
