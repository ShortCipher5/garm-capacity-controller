# syntax=docker.io/docker/dockerfile@sha256:7b32114e84ca21aeb2d6f871a0b62b3a0762193f75d9afd048ee4cbe889f3148
# Build-only Tier 1 writer artifact. No runnable image or service launcher.
# Frontend and Go 1.26.10 Bookworm pins match the reviewed linux/amd64 build recipe.
FROM docker.io/library/golang@sha256:2dcb1e14f35e4cc1db2186947cba2d19a9fce4d48a27c50658bd203c90fcc183 AS build
WORKDIR /src
ENV GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN test "$(go env GOOS GOARCH GOVERSION)" = "$(printf 'linux\namd64\ngo1.26.10')" \
    && go mod download && go mod verify
COPY cmd ./cmd
COPY internal ./internal
# The separately operated writer opens the active ledger; keep the canonical
# SQLite implementation and its CGO toolchain. Never execute the writer here.
RUN --network=none mkdir /out \
    && CGO_ENABLED=1 go build -mod=readonly -trimpath -buildvcs=false \
       -o /out/capacity-tier1-writer ./cmd/capacity-tier1-writer \
    && cd /out && sha256sum capacity-tier1-writer > SHA256SUMS \
    && chmod 0555 capacity-tier1-writer && chmod 0444 SHA256SUMS

FROM scratch AS tier1-writer-artifact
COPY --from=build /out/ /
