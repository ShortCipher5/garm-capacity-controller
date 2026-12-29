# Reviewing packaged components

The disposable packaging workflow publishes release-inventory.json and
release-delta.json in the packaging status artifact. The inventory maps each
Dockerfile release target and exported executable to the source commit,
executable SHA-256, Go compiler and modules, CGO setting, ELF dependencies,
embedded inputs and build base digests. Stopped service containers provide
the local image configuration digest and installed Debian packages. A flat
export has no runtime OS until installed. Qualify its required libraries
against the destination separately.

For the gateway, asset hashes identify the actual web files. Entries under
shipped identify the locked dependencies attributed by Vite to each emitted
JavaScript chunk. Build and runtime-input entries describe lockfile inputs.
No entry authorizes deployment or establishes installed readiness.

## Release maintainer procedure

1. For the first collection with an existing release but no inventory, set
   the repository variable INVENTORY_BOOTSTRAP to true for one reviewed run.
   With no published stable release, CI automatically starts with an empty
   baseline. Every artifact then requires review.
2. Review the delta against the latest published stable release. CI downloads
   its release-inventory.json and verifies PREVIOUS_INVENTORY_SHA256 against
   the independently approved digest. Missing or mismatched pinned files
   stop comparison. The report includes changed, added and removed targets.
3. Release maintainers own pending decisions. Record advisories, owners and
   evidence privately under SECURITY.md. Keep public CI variables free of
   identities, credentials and advisory details. Set INVENTORY_REVIEW to a
   JSON object containing digest from the job summary and decision equal
   to accepted, or exception with an expires date in YYYY-MM-DD format.
   Exceptions become pending at midnight UTC on that date. A changed delta
   invalidates the decision. A warning requires manual resolution before
   promotion. This workflow never publishes a release.
4. Attach the approved release-inventory.json to the corresponding release,
   update PREVIOUS_INVENTORY_SHA256 from its independently verified bytes and
   remove bootstrap and prior decision variables.

For a single binary, use its matching clean checkout, toolchain, build flags
and independently recorded digest. Supply exported metadata for image and
asset comparisons.

```sh
python3 -B deploy/runtime/release_inventory.py "$binary" "$sha256" "$revision" "$bases" --metadata "$metadata" --previous "$previous"
```
