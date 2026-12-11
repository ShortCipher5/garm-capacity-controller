#!/bin/sh
# verify_production_entry_child.sh — the exact production allocation entry
# gate for the guarded pilot lane (#915/#907).
#
# Run on an isolated disposable Debian 13 full VM with the pinned 6.12.x
# kernel, as root, on an ext4 working tree, with the test's restricted loop
# setup (no production loop devices in use):
#
#   ./deploy/guarded-dir/verify_production_entry_child.sh
#
# The script reports uname, the working-tree filesystem and the allocator's
# actual error when the run fails, and exits nonzero unless the exact
# TestAllocateStorageProductionEntryFreshAndResume/fresh_and_resume child
# passes exactly once. A parent pass, a skipped child, a missing child, or a
# relaxed environment does NOT satisfy the gate.
set -eu

if [ "$(id -u)" != "0" ]; then
	echo "must run as root" >&2
	exit 1
fi

KERNEL="$(uname -sr)"
echo "uname: $KERNEL"
case "$KERNEL" in
	*" 6.12."*) ;;
	*)
		echo "REFUSED: production hostIdentity pins Linux 6.12.x; this host reports: $KERNEL" >&2
		echo "Run this script on the disposable Debian 13 VM with the pinned 6.12.x kernel." >&2
		exit 1
		;;
esac

FS="$(stat -f -c %T "$PWD")"
echo "working-tree filesystem: $FS"
if [ "$FS" != "ext2/ext3" ]; then
	echo "REFUSED: the allocation journal requires an ext4 working tree, found: $FS" >&2
	exit 1
fi

work="$(mktemp -d "$PWD/.prod-entry-verify.XXXXXX")"
trap 'rm -rf "$work"' EXIT
chmod 0700 "$work"

echo "compiling the dircustody test binary..."
go test -c -o "$work/dircustody.test" ./internal/dircustody

echo "running the exact production entry child..."
set +e
"$work/dircustody.test" -test.run '^TestAllocateStorageProductionEntryFreshAndResume$' -test.v > "$work/entry.log" 2>&1
status=$?
set -e
cat "$work/entry.log"

child_pass="$(grep -cF -- '--- PASS: TestAllocateStorageProductionEntryFreshAndResume/fresh_and_resume' "$work/entry.log" || true)"
child_bad="$(grep -cE -- '--- (SKIP|FAIL): TestAllocateStorageProductionEntryFreshAndResume/fresh_and_resume' "$work/entry.log" || true)"

echo "child terminal evidence: exit=$status pass_lines=$child_pass skip_or_fail_lines=$child_bad"
if [ "$status" -ne 0 ] || [ "$child_pass" != "1" ] || [ "$child_bad" != "0" ]; then
	echo "GATE FAILED: fresh_and_resume must pass exactly once (see allocator output above)" >&2
	exit 1
fi
echo "GATE PASSED: verified the real production allocation entry (fresh fail-closed hold + resume on the durable backing record)"
