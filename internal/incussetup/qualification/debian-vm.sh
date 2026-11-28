#!/usr/bin/env bash
# Whole host and VM are disposable GitHub-hosted fixtures. Never use a live runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && -c /dev/kvm ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ ! -e /var/lib/incus ]] && ! command -v incus >/dev/null || exit 1
: "${RUNNER_TEMP:?disposable directory required}"
work=$(mktemp -d "$RUNNER_TEMP/incus-onboard.XXXXXXXX")
vm="onboarding-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
# All daemon and network changes here are on the throwaway Actions VM, not on a remote.
sudo timeout 150 apt-get update -qq
sudo timeout 240 apt-get -y --no-remove install incus qemu-system-x86 ovmf
sudo timeout 30 systemctl start incus.socket
sudo timeout 30 incus admin waitready --timeout 20
ctl() { sudo timeout --kill-after=5s 90s incus "$@"; }
ctl storage create qualification-dir dir
ctl network create qualification0 ipv4.address=auto ipv4.nat=true ipv6.address=none
fingerprint=$(ctl image info --vm images:debian/13 | awk '/^Fingerprint:/ {print $2}')
[[ $fingerprint =~ ^[a-f0-9]{64}$ ]]
printf 'Debian 13 VM image: %s\n' "$fingerprint"
# The runner is destroyed on completion. Never reuse any pre-existing project or guest.
sudo timeout 300 incus init "images:$fingerprint" "$vm" --vm --no-profiles \
  --storage qualification-dir --network qualification0 -c limits.cpu=2 -c limits.memory=2GiB \
  -c security.secureboot=false
ctl start "$vm"
available=false
for _ in {1..60}; do
  if sudo timeout 5s incus exec "$vm" -- /bin/true 2>/dev/null; then available=true; break; fi
  sleep 2
done
[[ $available == true ]]
ctl file push internal/incussetup/recipe.py "$vm/root/recipe.py"
ctl file push internal/incussetup/qualification/verify.py "$vm/root/verify.py"
# Update the signed index in the fixture, not in the onboarding recipe.
sudo timeout 300 incus exec "$vm" -- /usr/bin/apt-get -o Acquire::Retries=3 update -qq
sudo timeout 240 incus exec "$vm" -- /usr/bin/apt-get -y --no-remove --no-install-recommends install python3-apt
# Real subprocesses with apt, systemd, Unix API and journal. Do not substitute a mock.
sudo timeout 500 incus exec "$vm" -- /usr/bin/python3 -I /root/verify.py | tee "$work/result.log"
grep -Fx 'PASS fresh Debian install, identity, preservation and interruption safety; no placement grant' "$work/result.log"
