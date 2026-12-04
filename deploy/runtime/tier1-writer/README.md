# Tier 1 writer build-only artifact

The separately operated `capacity-tier1-writer` is not included in the
default gateway, the managed gateway/ingress OCI recipes, or the legacy writer
recovery bundle. This standalone recipe leaves all of those images unchanged.
It builds only the Linux amd64 writer binary and an adjacent checksum. The
recipe starts no service and stages no configuration, credentials or ledger.

From the root of an exact reviewed controller checkout, use an empty output
directory outside the checkout:

```sh
docker buildx build --platform=linux/amd64 \
  --file deploy/runtime/tier1-writer/Dockerfile --target tier1-writer-artifact \
  --output type=local,dest=/path/to/empty-writer-artifacts .
(cd /path/to/empty-writer-artifacts && sha256sum -c SHA256SUMS)
```

Keep the source commit, recipe identity and artifact checksum with the review.
The artifact uses CGO for SQLite; qualify the exact binary on a compatible
Debian Bookworm/glibc runtime before use. The adjacent checksum detects an
accidental mismatch; it is not an independent signature, trusted release
approval, installed-build qualification or authority to migrate, activate or
run the writer. See [Tier 1 writer design](../../../docs/tier1-production-writer.md)
for the separate service, role and ledger boundaries.
