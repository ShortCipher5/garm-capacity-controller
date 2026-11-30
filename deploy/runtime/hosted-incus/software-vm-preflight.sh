#!/usr/bin/env bash
set -euo pipefail
umask 077
export LC_ALL=C
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
[[ ${ImageOS:-} == ubuntu24 && ${RUNNER_ARCH:-} == X64 && $(uname -m) == x86_64 && $(id -u) != 0 ]]
[[ ${GITHUB_EVENT_NAME:-} == pull_request || ${GITHUB_EVENT_NAME:-} == workflow_dispatch ]]
: "${RUNNER_TEMP:?}"
[[ $RUNNER_TEMP == /* && -d $RUNNER_TEMP && ! -L $RUNNER_TEMP ]]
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
if [[ -f /etc/apt/apt-mirrors.txt && ! -L /etc/apt/apt-mirrors.txt ]] &&
  awk '$1 == "http://azure.archive.ubuntu.com/ubuntu/" && $2 == "priority:1" && NF == 2 { hit=1 } END { exit !hit }' /etc/apt/apt-mirrors.txt; then
  printf 'http://azure.archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://archive.ubuntu.com/ubuntu/\tpriority:2\nhttps://security.ubuntu.com/ubuntu/\tpriority:3\n' > "$apt_work/mirrors"
  uri="mirror+file:$apt_work/mirrors"
else
  printf 'https://archive.ubuntu.com/ubuntu/\tpriority:1\nhttps://security.ubuntu.com/ubuntu/\tpriority:2\n' > "$apt_work/mirrors"
  uri="mirror+file:$apt_work/mirrors"
fi
printf 'Types: deb\nURIs: %s\nSuites: noble noble-updates noble-security\nComponents: main universe\nArchitectures: amd64\nSigned-By: %s\n' "$uri" "$root" > "$apt_work/sources/ubuntu.sources"
chmod 644 "$apt_work/mirrors" "$apt_work/sources/ubuntu.sources"
opts=(-o "Dir::Etc::sourcelist=/dev/null" -o "Dir::Etc::sourceparts=$apt_work/sources"
      -o "Dir::Etc::preferences=/dev/null" -o "Dir::Etc::preferencesparts=/dev/null"
      -o "Dir::State::lists=$apt_work/lists" -o "Dir::Cache::archives=$apt_work/archives"
      -o "Dir::Cache::pkgcache=" -o "Dir::Cache::srcpkgcache="
      -o "Acquire::Languages=none" -o "Acquire::Retries=0"
      -o "Acquire::http::Timeout=15" -o "Acquire::https::Timeout=15"
      -o "Acquire::AllowInsecureRepositories=false" -o "APT::Get::AllowUnauthenticated=false")
timeout 180 sudo -n apt-get "${opts[@]}" -o APT::Update::Error-Mode=any update -q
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
  local endpoint bytes
  # The Debian archive redirects large ISO transfers to its primary Sweden
  # service. A 3xx response body is not an image; verify HTTPS and final origin.
  endpoint=$(curl --disable --fail --silent --show-error --proto '=https' --proto-redir '=https' \
    --tlsv1.2 --location --max-redirs 3 --connect-timeout 12 --max-time "$2" \
    --max-filesize "$3" --output "$1" --write-out '%{http_code} %{url_effective}' "$origin/$1")
  case "$endpoint" in
    "200 https://cdimage.debian.org/"*|"200 https://"*.ftp.acc.umu.se/*) ;;
    *) echo "Unexpected Debian archive redirect: $endpoint" >&2; return 1 ;;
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
python3 "$repo/check-software-vm-boot.py"
