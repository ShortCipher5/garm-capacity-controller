#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $(id -u) != 0 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
case "${1:-}" in
  '') [[ $# == 0 ]] || exit 2; retain=false; fixture=false ;;
  --retain-for-vm) [[ $# == 1 ]] || exit 2; retain=true; fixture=false ;;
  --retain-for-quota-vm) [[ $# == 1 ]] || exit 2; retain=true; fixture=true ;;
  *) exit 2 ;;
esac
: "${RUNNER_TEMP:?}"
[[ $RUNNER_TEMP == /* && -d $RUNNER_TEMP && ! -L $RUNNER_TEMP ]]
script_dir=$(cd "$(dirname "$0")" && pwd -P)
work=$(mktemp -d "$RUNNER_TEMP/gcc-debian-vm-bundle.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
mkdir -m 700 "$work"/{keys,lists,archive,gnupg,provenance}
cd "$work"
export GNUPGHOME="$work/gnupg"
fetch_key() {
  local name=$1 expected=$2 found
  curl --disable --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 30 \
    --connect-timeout 10 --max-filesize 131072 --output "$name" "https://ftp-master.debian.org/keys/$name"
  found=$(gpg --batch --with-colons --show-keys "$name" | awk -F: '
    $1=="pub" { count++; want=1; next }
    $1=="fpr" && want { print $10; want=0 }
    END { exit !(count==1 && !want) }')
  [[ $found == "$expected" ]]
  gpg --batch --dearmor --output "keys/${name%.asc}.gpg" "$name"
}
fetch_key archive-key-13.asc 04B54C3CDCA79751B16BC6B5225629DF75B188BD
fetch_key release-13.asc 41587F7DB8C774BCCF131416762F67A0B2C39DE4
fetch_key archive-key-13-security.asc 5E04A1E3223A19A20706E20F9904613D4CCE68C6
cat keys/archive-key-13.gpg keys/release-13.gpg > keys/trixie.gpg
cp keys/archive-key-13-security.gpg keys/trixie-security.gpg
# Debian Release files carry older rollover cross-signatures. The audit
# keyrings validate those as well; APT still accepts only the Trixie keys.
fetch_key archive-key-12.asc B8B80B5B623EAB6AD8775C45B7C5D7D6350947F8
fetch_key archive-key-12-security.asc 05AB90340C0C5E797F44A8C8254CF3B5AEC0A8F0
cat keys/trixie.gpg keys/archive-key-12.gpg > keys/audit-trixie.gpg
cat keys/trixie-security.gpg keys/archive-key-12-security.gpg > keys/audit-trixie-security.gpg
cat > sources.list <<EOF
deb [arch=amd64 signed-by=$work/keys/trixie.gpg] https://deb.debian.org/debian trixie main contrib
deb [arch=amd64 signed-by=$work/keys/trixie-security.gpg] https://deb.debian.org/debian-security trixie-security main contrib
EOF
# An empty, private status file forces apt to resolve the Debian dependency
# closure independent of packages installed on the Ubuntu GitHub runner.
: > status
cat > apt.conf <<EOF
Dir::Etc::parts "/dev/null";
Dir::Etc::main "/dev/null";
Dir::Etc::sourcelist "$work/sources.list";
Dir::Etc::sourceparts "/dev/null";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "/dev/null";
Dir::State::status "$work/status";
Dir::State::lists "$work/lists";
Dir::State::extended_states "$work/extended_states";
Dir::Cache::archives "$work/archive";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architecture "amd64";
APT::Architectures { "amd64"; };
APT::Get::List-Cleanup "false";
APT::Get::AllowUnauthenticated "false";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Languages "none";
Acquire::Retries "1";
Acquire::https::Timeout "20";
Acquire::http::AllowRedirect "false";
Acquire::https::AllowRedirect "false";
Acquire::GzipIndexes "true";
EOF
export APT_CONFIG="$work/apt.conf"
spec=(
  incus-base=6.0.4-2+deb13u12 incus-client=6.0.4-2+deb13u12
  linux-image-6.12.118+deb13-amd64=6.12.118-1 linux-headers-6.12.118+deb13-amd64=6.12.118-1
  zfsutils-linux=2.3.9-0+deb13u1 zfs-dkms=2.3.9-0+deb13u1
)
printf '%s\n' "${spec[@]}" > provenance/requested.lock
printf 'Download-only fixed Debian ABI and package plan:\n'
cat provenance/requested.lock
timeout 170 apt-get -o APT::Update::Error-Mode=any update
timeout 45 apt-get --simulate --no-install-recommends --no-remove install "${spec[@]}" > provenance/apt-plan.txt
timeout 430 apt-get --download-only --yes --no-install-recommends --no-remove install "${spec[@]}"
if [[ $fixture == true ]]; then
  # Fixture BusyBox is independently signed and extracted, not installed on the
  # VM or runner. Do not let it replace the base system's busybox package.
  printf '%s\n' 'busybox-static=1:1.37.0-6+b9' >> provenance/requested.lock
  (cd archive && timeout 40 apt-get download 'busybox-static=1:1.37.0-6+b9')
fi
python3 "$script_dir/verify-debian-vm-bundle.py" "$work"
# The next same-job VM stage can attach work/archive/ and work/provenance/ as
# read-only offline media after verification. This preflight exports no .deb.
if [[ $retain == true ]]; then
  target="$RUNNER_TEMP/gcc-debian-vm-offline-bundle"
  [[ ! -e $target && ! -L $target ]]
  mkdir -m 700 bundle bundle/packages
  mv -- archive/*.deb bundle/packages/
  mv -- provenance bundle/provenance
  # Same-directory filesystem rename publishes only a fully verified bundle.
  mv -T --no-clobber -- bundle "$target"
  [[ ! -e bundle && -f $target/provenance/verified.lock.json ]]
  printf 'Offline package/provenance bundle ready in disposable runner workspace\n'
else
  cp provenance/verified.lock.json "$RUNNER_TEMP/gcc-debian-vm-verified.lock.json"
fi
