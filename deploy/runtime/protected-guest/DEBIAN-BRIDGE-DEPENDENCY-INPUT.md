# Verified Incus bridge dependency input (signature adapter required)

`debian_bridge_dependency_input.py` selects the single reviewed `dnsmasq-base`
row for the Incus managed-bridge prerequisite from authenticated Debian suite
evidence. It composes `build_suite_evidence` (independently pinned lock digest,
reviewed suite scopes, signature verification, validity window, exact Packages
index) with `match_package_inputs`, then binds the locked row's version,
architecture, filename, size and SHA-256 to the authenticated InRelease and
index pins of its approved suite. The emitted canonical JSON document is
authoritative only together with its independently pinned SHA-256, exactly
like the reviewed lock bytes it derives from; the Go
`incussetup.FreezeVerifiedBridgeDependencyPlan` re-validates that digest,
shape, window and host binding before freezing a review plan.

This is not an install approval. It acquires nothing, resolves no
dependencies, verifies no .deb bytes, and changes no host. The reviewed
projection for this pass is exactly one native `dnsmasq-base` row; a lock
carrying anything else is refused rather than projected with invented
dependency edges. Local `apt-cache` output and the Add Server UI hint remain
candidate information and are never an input here.

## Missing input keeping the live path blocked

No OpenPGP signature adapter ships in this repository (see
DEBIAN-SUITE-EVIDENCE.md): `select_bridge_dependency_input` requires the same
independently reviewed in-process `SignatureVerifier`, and refuses without
one. DEBIAN-SIGNATURE-ADAPTER.md records the probed environment, why the
available `gpgv` 2.2.40 and the absent `sqv` (< 1.5.0) cannot satisfy the
contract, and the exact missing executable, reference-time capability and
keyring requirements. A production run additionally needs the
operator-reviewed bridge lock bytes with their independently pinned SHA-256
and the cooled suite artifacts.
Until those exist, no verified document can be produced and every downstream
consumer must stay blocked. Do not substitute a custom verifier, local APT
metadata, or a different Debian suite to unblock it.

    python3 -B -m unittest discover -s deploy/runtime/protected-guest -p 'test_debian_bridge_dependency_input.py' -v
