#!/bin/sh
# Disposable fixtures only. Accept no paths, credentials or external binaries.
set -eu
[ "$#" -eq 0 ] || exit 2
log=$(mktemp)
trap 'rm -f "$log"' EXIT
if ! go test -race -count=1 -v ./internal/admission -run '^TestGuardedCustody(AcrossProcesses|BlocksGrantAfterRestore)$' >"$log" 2>&1; then
    cat "$log"
    exit 1
fi
cat "$log"
grep -q '^--- PASS: TestGuardedCustodyAcrossProcesses (' "$log"
grep -q '^--- PASS: TestGuardedCustodyBlocksGrantAfterRestore (' "$log"
