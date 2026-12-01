#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $(id -u) != 0 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
: "${RUNNER_TEMP:?}"
[[ $RUNNER_TEMP == /* && -d $RUNNER_TEMP && ! -L $RUNNER_TEMP ]]
case "${1:-}" in
  '') [[ $# == 0 ]] || exit 2; mode=boot ;;
  --persistent-root) [[ $# == 1 ]] || exit 2; mode=persistent-root ;;
  --native-packages) [[ $# == 1 ]] || exit 2; mode=native-packages ;;
  --native-quota) [[ $# == 1 ]] || exit 2; mode=native-quota ;;
  --native-running-quota) [[ $# == 1 ]] || exit 2; mode=native-running-quota ;;
  --native-running-smoke) [[ $# == 1 ]] || exit 2; mode=native-running-smoke ;;
  *) exit 2 ;;
esac
repo=$(cd "$(dirname "$0")" && pwd -P)
tmp=$(mktemp -d "$RUNNER_TEMP/gcc-vm-preflight.XXXXXXXX")
trap 'rm -rf -- "$tmp"' EXIT
cd "$tmp"
root=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[[ -s $root ]]
# Build scoped Ubuntu sources; never use configured third-party APT sources.
apt_work=$(mktemp -d /tmp/gcc-vm-apt.XXXXXXXX)
cleanup() { local rc=$?; trap - EXIT; sudo -n rm -rf -- "$apt_work"; rm -rf -- "$tmp"; exit "$rc"; }
trap cleanup EXIT
chmod 755 "$apt_work"
mkdir "$apt_work/sources" "$apt_work/lists" "$apt_work/archives"
chmod 755 "$apt_work/sources" "$apt_work/lists" "$apt_work/archives"
ubuntu_archive='https://archive.ubuntu.com/ubuntu/'
ubuntu_security='https://security.ubuntu.com/ubuntu/'
image_mirrors=/etc/apt/apt-mirrors.txt
preferred=''
# Use the same exact runner-image URI allowlist as the private Incus fixture.
if [[ -f $image_mirrors && ! -L $image_mirrors && $(stat -c %u "$image_mirrors") == 0 ]]; then
  for allowed in 'http://azure.archive.ubuntu.com/ubuntu/' 'http://us-east-2.ec2.archive.ubuntu.com/ubuntu/'; do
    if awk -v uri="$allowed" '$1 == uri && $2 == "priority:1" && NF == 2 { found=1 } END { exit !found }' "$image_mirrors"; then
      preferred=$allowed
      break
    fi
  done
fi
if [[ -n $preferred ]]; then
  printf '%s\tpriority:1\n%s\tpriority:2\n' "$preferred" "$ubuntu_archive" > "$apt_work/archive-mirrors"
  printf '%s\tpriority:1\n%s\tpriority:2\n' "$preferred" "$ubuntu_security" > "$apt_work/security-mirrors"
  chmod 644 "$apt_work/archive-mirrors" "$apt_work/security-mirrors"
  ubuntu_archive="mirror+file:$apt_work/archive-mirrors"
  ubuntu_security="mirror+file:$apt_work/security-mirrors"
  printf 'Ubuntu archive preference: %s (separate official HTTPS fallbacks)\n' "$preferred"
else
  printf 'No recognized preinstalled cloud mirror; using official Ubuntu HTTPS sources\n'
fi
cat > "$apt_work/sources/ubuntu.sources" <<EOF
Types: deb
URIs: $ubuntu_archive
Suites: noble noble-updates
Components: main universe
Architectures: amd64
Signed-By: $root

Types: deb
URIs: $ubuntu_security
Suites: noble-security
Components: main universe
Architectures: amd64
Signed-By: $root
EOF
chmod 644 "$apt_work/sources/ubuntu.sources"
opts=(-o "Dir::Etc::sourcelist=/dev/null" -o "Dir::Etc::sourceparts=$apt_work/sources"
      -o "Dir::Etc::preferences=/dev/null" -o "Dir::Etc::preferencesparts=/dev/null"
      -o "Dir::State::lists=$apt_work/lists" -o "Dir::Cache::archives=$apt_work/archives"
      -o "Dir::Cache::pkgcache=" -o "Dir::Cache::srcpkgcache="
      -o "Acquire::Languages=none" -o "Acquire::Retries=0"
      -o "Acquire::http::Timeout=15" -o "Acquire::https::Timeout=15"
      -o "Acquire::AllowInsecureRepositories=false" -o "APT::Get::AllowUnauthenticated=false")
# Retry transient index fetches inside the existing strict wall-clock limit.
timeout 180 sudo -n apt-get "${opts[@]}" -o Acquire::Retries=2 -o APT::Update::Error-Mode=any update -q
pkgs=()
for p in debian-keyring qemu-system-x86 xorriso; do
  v=$(timeout 15 sudo -n apt-cache "${opts[@]}" policy "$p" | awk '$1 == "Candidate:" {print $2}')
  [[ $v =~ ^[0-9][a-zA-Z0-9.+:~-]+$ ]]
  pkgs+=("$p=$v")
done
printf 'Exact signed tooling selected: %s\n' "${pkgs[*]}"
timeout 240 sudo -n env DEBIAN_FRONTEND=noninteractive apt-get "${opts[@]}" --no-remove --yes --no-install-recommends install "${pkgs[@]}"
cdkey=DF9B9C49EAA9298432589D76DA87E80D6294BE9B
rolekey=/usr/share/keyrings/debian-role-keys.gpg
[[ -f $rolekey ]] || rolekey=/usr/share/keyrings/debian-role-keys.pgp
[[ -s $rolekey ]]
mkdir -m 700 gnupg
# Extract only the documented Debian CD role key from the signed packaged keyring.
gpg --batch --homedir "$PWD/gnupg" --no-default-keyring --keyring "$rolekey" --export "$cdkey" > cdrole.gpg
[[ -s cdrole.gpg ]]
origin=https://cdimage.debian.org/cdimage/archive/13.2.0/amd64/iso-cd
iso=debian-13.2.0-amd64-netinst.iso
get() {
  local endpoint authority bytes
  # The Debian archive redirects large ISO transfers to its primary Sweden
  # service. A 3xx response body is not an image; verify HTTPS and final origin.
  endpoint=$(curl --disable --fail --silent --show-error --proto '=https' --proto-redir '=https' \
    --tlsv1.2 --location --max-redirs 3 --connect-timeout 12 --max-time "$2" \
    --max-filesize "$3" --output "$1" --write-out '%{http_code} %{url_effective}' "$origin/$1")
  [[ $endpoint == '200 https://'* ]] || { echo "Unsuccessful Debian archive transfer: $endpoint" >&2; return 1; }
  authority=${endpoint#200 https://}
  authority=${authority%%/*}
  [[ $authority =~ ^[A-Za-z0-9.-]+$ ]] || return 1
  case "$authority" in
    cdimage.debian.org|ftp.acc.umu.se|*.ftp.acc.umu.se) ;;
    *) echo "Unexpected Debian archive redirect host: $authority" >&2; return 1 ;;
  esac
  bytes=$(stat -c '%s' "$1")
  printf 'Downloaded %s: %s bytes from %s\n' "$1" "$bytes" "${endpoint#200 }"
}
get SHA512SUMS 35 1048576
get SHA512SUMS.sign 35 65536
gpgv --homedir "$PWD/gnupg" --keyring "$PWD/cdrole.gpg" --status-fd 1 SHA512SUMS.sign SHA512SUMS > verification
awk -v want="$cdkey" '$1=="[GNUPG:]" && $2=="VALIDSIG" && ($3==want || $NF==want) { hit=1 } END {exit !hit}' verification
awk -v iso="$iso" '($2==iso || $2=="*"iso) && length($1)==128 && $1~/^[a-f0-9]+$/ {print $1 "  " iso; n++} END {exit n!=1}' SHA512SUMS > selected.sha512
get "$iso" 180 1073741824
sha512sum --check --strict selected.sha512
timeout 30 xorriso -osirrox on -indev "$iso" -extract /install.amd/vmlinuz kernel -extract /install.amd/initrd.gz initrd.gz
[[ -s kernel && -s initrd.gz ]]
if [[ $mode == persistent-root ]]; then
  python3 "$repo/install-software-vm-root.py" "$iso"
elif [[ $mode == native-packages || $mode == native-quota || $mode == native-running-quota || $mode == native-running-smoke ]]; then
  python3 "$repo/install-software-vm-root.py" "$iso" "--$mode"
else
  python3 "$repo/check-software-vm-boot.py"
fi
