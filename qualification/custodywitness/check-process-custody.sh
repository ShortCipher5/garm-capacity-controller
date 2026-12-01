#!/bin/sh
# Disposable same-UID, test-binary-only qualification. Never pass real stores.
set -eu
cd "$(dirname "$0")/../.."
go test -race -count=1 -v ./internal/admission -run '^TestGuardedCustodyAcrossProcesses$'
