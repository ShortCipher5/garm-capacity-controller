#!/usr/bin/env bash
# Whole host and VM are disposable GitHub-hosted fixtures. Never use a live runner.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && -c /dev/kvm ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
qualify_listener=${QUALIFY_PACKAGED_LISTENER_RESTART:-false}
qualify_direct=${QUALIFY_DIRECT_PACKAGED_LISTENER:-false}
[[ $qualify_listener == true || $qualify_listener == false ]]
[[ $qualify_direct == true || $qualify_direct == false ]]
[[ $qualify_listener == false || $qualify_direct == false ]]
if [[ $qualify_listener == true || $qualify_direct == true ]]; then
  [[ $GITHUB_EVENT_NAME == workflow_dispatch && ${GITHUB_REF:-} == refs/heads/main ]]
fi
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
# Docker on the GitHub runner can drop forwarded packets after Incus NAT is set up.
# Allow only this disposable bridge's HTTP(S) egress via the default uplink and replies.
# Do not change FORWARD's policy, stop Docker, or open inbound connections.
if sudo iptables -w 5 -S DOCKER-USER >/dev/null 2>&1; then
  uplink=$(ip -4 route show default | awk '$1=="default" {for (i=1;i<NF;i++) if ($i=="dev") {print $(i+1); exit}}')
  [[ $uplink =~ ^[[:alnum:]_.-]+$ && $uplink != qualification0 ]]
  egress=(-i qualification0 -o "$uplink" -p tcp -m multiport --dports 80,443 -m conntrack --ctstate NEW,ESTABLISHED -j ACCEPT)
  replies=(-i "$uplink" -o qualification0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT)
  drop_fixture_rules() {
    sudo iptables -w 5 -D DOCKER-USER "${replies[@]}" || :
    sudo iptables -w 5 -D DOCKER-USER "${egress[@]}" || :
  }
  trap drop_fixture_rules EXIT
  sudo iptables -w 5 -I DOCKER-USER 1 "${egress[@]}"
  sudo iptables -w 5 -I DOCKER-USER 1 "${replies[@]}"
fi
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
# A working guest agent does not imply DHCP supplied a default route yet.
ctl exec "$vm" -- timeout 45 sh -ec 'until ip -4 route show default | grep -q "^default "; do sleep 1; done'
# This is an IPv4-only fixture. Fail here on a mirror error instead of reusing
# stale signed indexes from the base image. The production recipe is unchanged.
printf '%s\n' 'Acquire::ForceIPv4 "true";' > "$work/qualification-ipv4"
ctl file push "$work/qualification-ipv4" "$vm/etc/apt/apt.conf.d/99qualification-ipv4"
sudo timeout 300 incus exec "$vm" -- /usr/bin/apt-get -o Acquire::Retries=3 -o APT::Update::Error-Mode=any update -qq
sudo timeout 240 incus exec "$vm" -- /usr/bin/apt-get -y --no-remove --no-install-recommends install python3-apt openssl
# Real subprocesses with apt, systemd, Unix API and journal. Do not substitute a mock.
sudo timeout 500 incus exec "$vm" -- /usr/bin/python3 -I /root/verify.py | tee "$work/result.log"
grep -Fx 'PASS fresh Debian install, identity, preservation and interruption safety; no placement grant' "$work/result.log"
grep -Fx 'PASS private scoped client trust, verified TLS listener and authenticated resources' "$work/result.log"
grep -Fx 'PASS scoped disposable guest root storage, private bridge DHCP and measured CPU/RAM' "$work/result.log"

# Optional observation after the real Debian packaging/guest qualification.
# Restart only the service in this newly created nested Debian VM, not the
# Ubuntu runner daemon, not incus.socket, and not any external host.
if [[ $qualify_listener == true ]]; then
  ctl file push internal/incussetup/qualification/incus_listener_candidate.py "$vm/root/incus_listener_candidate.py"
  ctl exec "$vm" -- /usr/bin/python3 -I /root/incus_listener_candidate.py > "$work/listener-before.json"
  ctl exec "$vm" -- /usr/bin/systemctl restart incus.service
  ctl exec "$vm" -- /usr/bin/python3 -I /root/incus_listener_candidate.py > "$work/listener-after.json"
  cat -- "$work/listener-before.json" "$work/listener-after.json" |
    python3 -I internal/incussetup/qualification/incus_listener_candidate.py --compare |
    tee "$work/listener-comparison.json"
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    # Publish only fixed classifications, not the guest observation payload.
    python3 -I - "$work/listener-comparison.json" >> "$GITHUB_OUTPUT" <<'PY'
import json
import sys

with open(sys.argv[1], "rb") as source:
    raw = source.read(8193)
if len(raw) > 8192:
    raise RuntimeError("oversized disposable listener comparison")
report = json.loads(raw)
allowed = {"pid1-not-qualified", "other-peer-not-qualified", "mainpid-match-candidate-only"}
if (report.get("scope") != "disposable-debian13-local-observation-only"
        or report.get("same_boot") is not True
        or report.get("direct_listener_qualified") is not False
        or report.get("reboot_tested") is not False):
    raise RuntimeError("unexpected disposable listener comparison")
pair = report["before"]["finding"], report["after_restart"]["finding"]
if not all(finding in allowed for finding in pair):
    raise RuntimeError("unknown disposable listener finding")
print("listener_before=" + pair[0])
print("listener_after=" + pair[1])
PY
  fi
fi

# A distinct optional experiment. Stop the stock units only in the new nested
# Debian guest, leaving package files and the Actions runner service untouched.
if [[ $qualify_direct == true ]]; then
  ctl exec "$vm" -- /usr/bin/systemctl stop incus-startup.service
  ctl exec "$vm" -- /usr/bin/systemctl stop incus.service incus.socket
  ctl file push internal/incussetup/qualification/incus_direct_listener_candidate.py "$vm/root/incus_direct_listener_candidate.py"
  direct_finding=$(ctl exec "$vm" -- /usr/bin/python3 -I /root/incus_direct_listener_candidate.py)
  [[ $direct_finding == direct-peer-matched-old-stream-closed-candidate-only ]]
  printf '%s\n' "$direct_finding"
  if [[ -n ${GITHUB_OUTPUT:-} ]]; then
    printf 'direct_listener_finding=%s\n' "$direct_finding" >> "$GITHUB_OUTPUT"
  fi
fi
