# Tier 1 writer build-only artifact

The separately operated `capacity-tier1-writer` is not included in the
default gateway, the managed gateway/ingress OCI recipes, or the legacy writer
recovery bundle. This standalone recipe leaves all of those images unchanged.
It builds only the Linux amd64 writer binary and an adjacent checksum. The
recipe starts no service and stages no configuration, credentials or ledger.

The builder is the Docker Official Image `golang:1.26.11-bookworm`, pinned to
its Linux amd64 **image manifest**, not its multi-architecture index:
`sha256:66c04b389c4b0a2e0f0d51f3a37de0109650887a321b2a3b8cd9f573d7490a01`. Compare the
[Docker Hub image manifest](https://hub.docker.com/layers/library/golang/1.26.11-bookworm/images/sha256-66c04b389c4b0a2e0f0d51f3a37de0109650887a321b2a3b8cd9f573d7490a01)
and [Docker Library's pinned registry metadata](https://raw.githubusercontent.com/docker-library/repo-info/ad1d16d6a8fde74b8dd3304db0b8825de0c3a188/repos/golang/remote/1.26.11-bookworm.md).
The latter identifies the separate index `sha256:ea47ee45f1284d60f9cc09cb2c3bb4f508c256b640bd8bb30342ff13d1adcb52`
and records Debian Bookworm, amd64 and `GOLANG_VERSION=1.26.11`.

From the root of the exact reviewed unified controller checkout (with Go and
dependency security updates from #738), use an empty output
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
