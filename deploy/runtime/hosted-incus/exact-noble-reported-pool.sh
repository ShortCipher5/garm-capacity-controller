#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
umask 077
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
[[ ${GITHUB_RUN_ID:-} =~ ^[0-9]+$ && ${GITHUB_RUN_ATTEMPT:-} =~ ^[0-9]+$ ]]
[[ $# == 1 && $1 == /* && -x $1 && -f $1 && ! -L $1 && $(id -u) != 0 ]]
[[ -z ${INCUS_DIR:-} && -z ${INCUS_CONF:-} && -z ${INCUS_REMOTE:-} ]]
: "${RUNNER_TEMP:?need disposable GitHub runner temporary directory}"
[[ $RUNNER_TEMP == /* && -d $RUNNER_TEMP && ! -L $RUNNER_TEMP ]]
test_binary=$1
cd "$(dirname "$0")"
bash ./install-noble-incus-702.sh
inc() { sudo timeout --kill-after=5s 40s incus "$@" </dev/null; }
[[ $(inc remote get-default) == local ]]
[[ $(inc version | awk '$1=="Server" && $2=="version:" {print $3}') == 7.0.2 ]]
for key in core.https_address authorization.scriptlet authorization.client.tls-restricted; do
  [[ -z $(inc config get "$key") ]] || { echo 'Fresh fixture configuration already occupied' >&2; exit 1; }
done
work=$(mktemp -d "$RUNNER_TEMP/gcc-702-pool.XXXXXXXX")
suffix=${work##*.}; suffix=${suffix,,}
pool="garm-ci-reported-$suffix"
endpoint=https://127.0.0.1:8443
pool_owned=false; listener_owned=false; script_owned=false; routing_owned=false
fingerprints=()
cleanup() {
  local rc=$? failed=0 fp
  trap - EXIT; set +e
  if [[ $listener_owned == true ]]; then inc config unset core.https_address || failed=1; fi
  for fp in "${fingerprints[@]}"; do inc config trust remove "$fp" || failed=1; done
  if [[ $routing_owned == true ]]; then inc config unset authorization.client.tls-restricted || failed=1; fi
  if [[ $script_owned == true ]]; then inc config unset authorization.scriptlet || failed=1; fi
  if [[ $pool_owned == true ]]; then inc storage delete "$pool" || failed=1; fi
  rm -rf -- "$work" || failed=1
  if (( rc != 0 )); then exit "$rc"; fi
  if (( failed )); then echo 'Disposable raw-pool fixture cleanup failed' >&2; exit 1; fi
}
trap cleanup EXIT; trap 'exit 130' INT; trap 'exit 143' TERM
sudo cat /var/lib/incus/server.crt > "$work/daemon.pem"
openssl verify -CAfile "$work/daemon.pem" -verify_ip 127.0.0.1 "$work/daemon.pem" >/dev/null
for role in allowed denied; do
  openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 -subj "/CN=gcc-fixture-$role" \
    -keyout "$work/$role.key" -out "$work/$role.pem" 2>/dev/null
done
allow=$(openssl x509 -in "$work/allowed.pem" -outform DER | sha256sum | cut -d' ' -f1)
[[ $allow =~ ^[a-f0-9]{64}$ ]]
# Only this disposable daemon routes its restricted TLS class to this fixture
# scriptlet. Never install it over an existing daemon's authorization rules.
rule="def authorize(details, object, entitlement):
    return details.Username == \"$allow\" and object == \"server:incus\" and entitlement == \"can_view_resources\""
# Use one key=value argument: the rule contains ==, which otherwise looks
# like a second assignment to the Incus CLI.
inc config set "authorization.scriptlet=$rule"
script_owned=true
inc config set authorization.client.tls-restricted scriptlet
routing_owned=true
for role in allowed denied; do
  fp=$(openssl x509 -in "$work/$role.pem" -outform DER | sha256sum | cut -d' ' -f1)
  [[ $fp =~ ^[a-f0-9]{64}$ ]]
  # The scriptlet controls this class before the certs are trusted; the
  # documented TLS project's mutation permissions are never enabled.
  inc config trust add-certificate "$work/$role.pem" --restricted --projects default
  fingerprints+=("$fp")
done
inc storage create "$pool" dir
pool_owned=true
[[ $(inc list --format=json | jq 'length') == 0 ]]
inc query "/1.0/storage-pools/$pool/resources" | jq -er '.space.total | select(type=="number" and .>0)' > "$work/total"
inc config set core.https_address 127.0.0.1:8443
listener_owned=true
curl_fixture=(curl --disable --noproxy '*' --silent --show-error --connect-timeout 3 --max-time 10
  --proto '=https' --cacert "$work/daemon.pem" -o /dev/null -w '%{http_code}')
allowed=(--cert "$work/allowed.pem" --key "$work/allowed.key")
for attempt in 1 2 3 4 5; do
  if [[ $("${curl_fixture[@]}" "${allowed[@]}" "$endpoint/1.0/storage-pools/$pool/resources" 2>/dev/null) == 200 ]]; then break; fi
  if [[ $attempt == 5 ]]; then echo 'Disposable Incus pool resources authorization not ready' >&2; exit 1; fi
  sleep 1
done
[[ $("${curl_fixture[@]}" "$endpoint/1.0/storage-pools/$pool/resources") == 403 ]]
[[ $("${curl_fixture[@]}" "${allowed[@]}" "$endpoint/1.0/storage-pools/$pool") == 403 ]]
# Invalid body cannot create anything even if a daemon wrongly authorizes it;
# demand 403 rather than the validation error that would follow authorization.
[[ $("${curl_fixture[@]}" "${allowed[@]}" -H 'Content-Type: application/json' -d '{}' "$endpoint/1.0/instances?project=default") == 403 ]]
export GCC_HOSTED_REPORTED_POOL_DIR=$work GCC_HOSTED_REPORTED_POOL=$pool
timeout 45 "$test_binary" -test.run '^TestHostedIncusReportedPool702$' -test.v | tee "$work/go.log"
grep -Eq '^--- PASS: TestHostedIncusReportedPool702 \(' "$work/go.log"
[[ $(inc list --format=json | jq 'length') == 0 ]]
