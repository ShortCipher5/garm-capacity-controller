#!/bin/sh
# Isolated qualification only. No external endpoints, Docker or installed host files.
set -eu
test "$#" -eq 0 || { echo "This rehearsal accepts no host, credential or state arguments." >&2; exit 2; }
cd "$(dirname "$0")/../.."
for utility in bwrap go id mktemp readlink unshare; do command -v "$utility" >/dev/null; done
test "$(id -u)" != 0 && test -d /usr/lib64 || {
    echo "Run unprivileged on Linux with merged /usr, bubblewrap, user namespaces and cgo." >&2
    exit 1
}
umask 077
build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT
CGO_ENABLED=1 GOTOOLCHAIN=local GOWORK=off GOFLAGS= GOPROXY=off GONOPROXY=none GOSUMDB=off \
    go build -mod=readonly -trimpath -o "$build/" \
    ./cmd/capacity-managed-writer ./cmd/capacity-writer-custodian \
    ./cmd/garm-journal-init ./cmd/garm-journal-archive ./qualification/writercustodian
outside_netns=$(readlink /proc/self/ns/net)
# Do not bind host root, /run, homes, sockets, state or configuration. Start a
# new network namespace before bubblewrap; the harness enables its sole lo by ioctl.
unshare -Urn sh -eu -c '
OUTSIDE_NETNS="$1" "$2/writercustodian" enable-fixture-loopback
exec bwrap --unshare-user --unshare-pid --unshare-ipc --unshare-uts --unshare-cgroup-try \
    --uid 0 --gid 0 --die-with-parent --new-session --clearenv \
    --ro-bind /usr/lib /usr/lib --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib /lib --symlink usr/lib64 /lib64 \
    --ro-bind "$2" /rehearsal --tmpfs /run --proc /proc --dev /dev \
    --setenv OUTSIDE_NETNS "$1" \
    /rehearsal/writercustodian
' sh "$outside_netns" "$build"
