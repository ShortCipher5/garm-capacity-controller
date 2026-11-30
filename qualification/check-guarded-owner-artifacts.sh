#!/usr/bin/env bash
# Isolated negative packaging check. No startup authority is issued here.
set -euo pipefail
umask 077
export LC_ALL=C

usage() {
    printf '%s\n' 'Usage: bash qualification/check-guarded-owner-artifacts.sh OWNER SHA TAGGED_OWNER SHA PAIR_TEST SHA IDENTITY_TEST SHA' >&2
    exit 2
}

[[ $# == 8 && $(uname -s) == Linux && $(id -u) != 0 ]] || usage
work=$(mktemp -d)
trap '[[ ! -d $work ]] || rm -rf -- "$work"' EXIT
trap 'exit 1' HUP INT TERM
roles=(ordinary-owner tagged-owner claims-test identity-test)

for role in "${roles[@]}"; do
    file=$1
    pin=$2
    shift 2
    [[ $pin =~ ^[0-9a-f]{64}$ && $pin =~ [1-9a-f] && -f $file && ! -L $file ]] || usage
    # Verify a private copy, not the mutable source path that was read.
    cp -- "$file" "$work/$role"
    digest=$(sha256sum <"$work/$role")
    [[ ${digest%% *} == "$pin" ]] || { printf 'Hash mismatch: %s\n' "$role" >&2; exit 1; }
    chmod 0500 -- "$work/$role"
    printf '%s sha256:%s\n' "$role" "$pin"
done

cd "$work"
for role in ordinary-owner tagged-owner; do
    status=0
    env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" timeout -k 2 10 \
        "./$role" --capsule-config="$work/not-present.json" >"$role.log" 2>&1 || status=$?
    if [[ $status != 1 || $(cat -- "$role.log") != 'native control activation refused: exclusive native process, device and network confinement is not qualified for activation' || -e not-present.json ]]; then
        printf 'Expected installed pre-effect refusal: %s (exit %s)\n' "$role" "$status" >&2
        exit 1
    fi
done

run_test() {
    local file=$1 pattern=$2
    if ! env -i PATH=/usr/bin:/bin HOME="$work" TMPDIR="$work" timeout -k 2 65 \
        "./$file" "-test.run=^$pattern\$" -test.v -test.timeout=60s >"$file.log" 2>&1 ||
        ! grep -Fq -- "--- PASS: $pattern (" "$file.log" || ! grep -Fxq -- PASS "$file.log"; then
        printf 'Required test did not pass: %s\n' "$pattern" >&2
        cat -- "$file.log" >&2
        return 1
    fi
}

run_test claims-test TestGuardedDisposablePair
run_test identity-test TestGuardedCapsuleReadbackAcrossNativePeer
printf '%s\n' 'Packaged refusal and protocol fixture PASS; installed capsule and writer NOT QUALIFIED.'
