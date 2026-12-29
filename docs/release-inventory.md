# Reviewing packaged components

The disposable packaging workflow saves one inventory per gateway, ledger,
provider, stock ingress and CI history initializer executable. Find the JSON
files in the packaging status artifact. The inventory records the executable
SHA-256, source revision, Go compiler, linked modules, CGO setting, reviewed
base image digests, hashes of embedded project inputs and the gateway's
locked build and runtime JavaScript inputs. Base references describe the
whole build. The record does not enumerate OS packages or prove that every
locked npm dependency appears in a shipped chunk.

From the matching clean checkout, use the pinned Go toolchain and the same
build environment as the original artifact. Use an independently recorded
digest when verifying a release. A mismatch stops processing.

```sh
python3 -B deploy/runtime/release_inventory.py "$binary" "$sha256" "$revision" "$bases" --previous "$previous"
```

Compare inventories for the same target only. Changes list old and new values,
with null for an absent component. The packaging job records the digest at
collection time. Protect the prior inventory and review its provenance before
using it as a baseline. For each changed runtime component, assign an owner
for advisory review and record the decision, review date and expiration of
any exception in the private release record. Follow SECURITY.md for private
reporting. The inventory grants no authority to deploy.
