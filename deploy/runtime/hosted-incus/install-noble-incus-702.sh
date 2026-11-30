#!/usr/bin/env bash
# Install only the pinned daemon/client from the signed Zabbly Ubuntu 24.04 archive.
set -euo pipefail
umask 077
export LC_ALL=C
die() { printf 'native Incus 7.0.2 CI install: %s\n' "$*" >&2; exit 1; }
[[ "${GITHUB_ACTIONS:-}" == true && "${RUNNER_ENVIRONMENT:-}" == github-hosted &&
   "${RUNNER_OS:-}" == Linux && "${RUNNER_ARCH:-}" == X64 ]] || die 'requires GitHub-hosted Linux x64'
. /etc/os-release
[[ "$ID" == ubuntu && "$VERSION_CODENAME" == noble && "$(uname -m)" == x86_64 ]] ||
  die 'requires Ubuntu 24.04 amd64'
[[ ! -e /var/lib/incus && ! -L /var/lib/incus ]] || die 'preexisting daemon state'
for pkg in incus incus-base incus-client; do
  if dpkg-query -W "$pkg" >/dev/null 2>&1; then die 'preexisting Incus package state'; fi
done
[[ "$(systemctl show --value --property=LoadState incus.socket)" == not-found ]] ||
  die 'preexisting Incus socket unit'
sudo -n true
case "${1:-}" in
  '') [[ $# == 0 ]] || die 'unexpected installer arguments'; native_owner=false ;;
  --native-owner) [[ $# == 1 ]] || die 'unexpected installer arguments'; native_owner=true ;;
  *) die 'unexpected installer mode' ;;
esac
version='1:7.0.2-ubuntu24.04-202611021332'
publisher='4EFC590696CB15B87C73A3AD82CC8797C838DCFD'
work="$(mktemp -d /tmp/gcc-noble-incus.XXXXXXXX)"
cleanup() {
  local rc=$?
  trap - EXIT
  # apt-get runs as root and may create protected state under this exact directory.
  if [[ $work == /tmp/gcc-noble-incus.* && -d $work && ! -L $work ]]; then
    if ! timeout 15s sudo -n rm -rf -- "$work"; then
      printf 'Could not remove the temporary APT workspace\n' >&2
      if (( rc == 0 )); then rc=1; fi
    fi
  fi
  exit "$rc"
}
trap cleanup EXIT
chmod 755 "$work"
mkdir -m 0755 "$work/sources" "$work/lists" "$work/archives"
mkdir -m 0700 "$work/gnupg"
export GNUPGHOME="$work/gnupg"
# Standard hosted Ubuntu's signed archive is the only dependency source.
ubuntu_keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
[[ -s "$ubuntu_keyring" ]] || die 'Ubuntu archive keyring absent'
ubuntu_archive='https://archive.ubuntu.com/ubuntu/'
ubuntu_security='https://security.ubuntu.com/ubuntu/'
if [[ $native_owner == true ]]; then
  # Current actions/runner-images configure-apt-sources.sh publishes this
  # mirror list for Noble. Detect only its exact cloud-mirror entries, not
  # arbitrary URLs or apt source lines. All suites remain authenticated
  # with Ubuntu's existing archive keyring even on HTTP cloud mirrors.
  image_mirrors=/etc/apt/apt-mirrors.txt
  preferred=''
  if [[ -f $image_mirrors && ! -L $image_mirrors && $(stat -c %u "$image_mirrors") == 0 ]]; then
    for allowed in 'http://azure.archive.ubuntu.com/ubuntu/' 'http://us-east-2.ec2.archive.ubuntu.com/ubuntu/'; do
      if awk -v uri="$allowed" '$1 == uri && $2 == "priority:1" && NF == 2 { found = 1 } END { exit !found }' "$image_mirrors"; then
        preferred=$allowed
        break
      fi
    done
  fi
  if [[ -n $preferred ]]; then
    printf '%s\tpriority:1\n%s\tpriority:2\n' "$preferred" "$ubuntu_archive" >"$work/archive-mirrors"
    printf '%s\tpriority:1\n%s\tpriority:2\n' "$preferred" "$ubuntu_security" >"$work/security-mirrors"
    chmod 644 "$work/archive-mirrors" "$work/security-mirrors"
    ubuntu_archive="mirror+file:$work/archive-mirrors"
    ubuntu_security="mirror+file:$work/security-mirrors"
    printf 'Native-owner Ubuntu archive preference: %s (official HTTPS fallback)\n' "$preferred"
  else
    printf 'No recognized runner-image cloud mirror; using official Ubuntu HTTPS sources\n'
  fi
fi
cat >"$work/sources/ubuntu.sources" <<EOF
Types: deb
URIs: $ubuntu_archive
Suites: noble noble-updates
Components: main universe
Architectures: amd64
Signed-By: $ubuntu_keyring

Types: deb
URIs: $ubuntu_security
Suites: noble-security
Components: main universe
Architectures: amd64
Signed-By: $ubuntu_keyring
EOF
curl --silent --show-error --fail --proto '=https' --tlsv1.2 --connect-timeout 10 \
  --max-time 30 --max-filesize 65536 --output "$work/key.asc" https://pkgs.zabbly.com/key.asc
primary="$(gpg --batch --with-colons --show-keys "$work/key.asc" | awk -F: '
  $1 == "pub" { pub++; waiting=1 }
  $1 == "fpr" && waiting { print $10; waiting=0 }
  END { if (pub != 1 || waiting) exit 1 }
')"
[[ "$primary" == "$publisher" ]] || die 'unexpected Zabbly signing key'
gpg --batch --dearmor --output "$work/zabbly.gpg" "$work/key.asc"
chmod 644 "$work/zabbly.gpg"
cat >"$work/sources/zabbly.sources" <<EOF
Types: deb
URIs: https://pkgs.zabbly.com/incus/lts-7.0
Suites: noble
Components: main
Architectures: amd64
Signed-By: $work/zabbly.gpg
EOF
# Negative by default for any unrelated Zabbly package; Ubuntu dependencies retain
# their normal archive priority. These settings are scoped to these commands.
cat >"$work/preferences" <<'EOF'
Package: incus-base incus-client
Pin: origin pkgs.zabbly.com
Pin-Priority: 500

Package: *
Pin: origin pkgs.zabbly.com
Pin-Priority: -1
EOF
chmod 644 "$work/sources/"*.sources "$work/preferences"
opts=(
  -o "Dir::Etc::sourcelist=/dev/null"
  -o "Dir::Etc::sourceparts=$work/sources"
  -o "Dir::Etc::preferences=$work/preferences"
  -o "Dir::Etc::preferencesparts=-"
  -o "Dir::State::lists=$work/lists"
  -o "Dir::Cache::archives=$work/archives"
  -o "Dir::Cache::pkgcache="
  -o "Dir::Cache::srcpkgcache="
  -o "Acquire::Languages=none"
  -o "Acquire::Retries=2"
  -o "Acquire::https::Timeout=30"
  -o "Acquire::AllowInsecureRepositories=false"
  -o "Acquire::AllowDowngradeToInsecureRepositories=false"
  -o "APT::Get::AllowUnauthenticated=false"
)
if [[ $native_owner == true ]]; then
  printf 'Phase: refresh signed Ubuntu/Zabbly indexes (bounded to 240s)\n'
  opts+=(-o "Acquire::http::Timeout=15" -o "Acquire::https::Timeout=20" -o "Acquire::Retries=0" -o "Acquire::IndexTargets::deb::DEP-11::DefaultEnabled=false" -o "Acquire::IndexTargets::deb::CNF::DefaultEnabled=false")
fi
timeout 240s sudo -n env DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get "${opts[@]}" \
  -o APT::Update::Error-Mode=any update -q
pkgargs=(--no-remove --no-install-recommends install "incus-base=$version" "incus-client=$version")
timeout 35s sudo -n env DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get "${opts[@]}" -s "${pkgargs[@]}" >"$work/plan"
if grep -qE '^(Remv |The following packages will be DOWNGRADED:)' "$work/plan"; then
  die 'APT proposed package removal or downgrade'
fi
for pkg in incus-base incus-client; do
  awk -v pkg="$pkg" -v ver="$version" '
    $1=="Inst" && ($2==pkg || $2==pkg ":amd64") && $3=="(" ver { found++ }
    END { exit found != 1 }
  ' "$work/plan" || die "APT did not plan exact $pkg package"
done

# The disposable daemon requires a verifiable SAN on its loopback TLS endpoint.
# Seed the cert before package maintainer scripts can start the daemon.
openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 1 \
  -subj /CN=garm-ci-incus -addext 'subjectAltName=IP:127.0.0.1' \
  -keyout "$work/server.key" -out "$work/server.crt" >/dev/null 2>&1
sudo -n install -d -m 0711 /var/lib/incus
sudo -n install -m 0600 "$work/server.key" /var/lib/incus/server.key
sudo -n install -m 0644 "$work/server.crt" /var/lib/incus/server.crt
timeout 360s sudo -n env DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get "${opts[@]}" \
  --yes "${pkgargs[@]}"
for pkg in incus-base incus-client; do
  [[ "$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$pkg")" == "installed $version" ]] ||
    die "incorrect installed $pkg package"
done
sudo -n cmp "$work/server.crt" /var/lib/incus/server.crt || die 'preseed certificate changed'
timeout 35s sudo -n systemctl start incus.socket
timeout 90s sudo -n incus admin waitready
[[ "$(sudo -n incus query /1.0 | jq -er .environment.server_version)" == 7.0.2 ]] ||
  die 'unexpected Incus server API version'
if [[ $native_owner == true ]]; then
  printf 'Phase: running-kernel ZFS module available; verify Ubuntu ZFS userspace independently\n'
  if ! command -v zfs >/dev/null || ! command -v zpool >/dev/null; then
    # Reuse the exact same scoped signed Ubuntu indexes. Do not invoke system
    # APT again and do not install a different kernel as a side effect.
    zfs_version=$(timeout 20 sudo -n apt-cache "${opts[@]}" policy zfsutils-linux | awk '$1 == "Candidate:" {print $2}')
    [[ $zfs_version =~ ^[0-9][a-zA-Z0-9.+:~-]+$ ]] || die 'no signed Ubuntu zfsutils-linux candidate'
    printf 'Installing signed Ubuntu ZFS userspace candidate %s\n' "$zfs_version"
    timeout 140s sudo -n env DEBIAN_FRONTEND=noninteractive LC_ALL=C apt-get "${opts[@]}" \
      --no-remove --no-install-recommends --yes install "zfsutils-linux=$zfs_version" || die 'ZFS userspace installation failed'
  fi
  command -v zfs >/dev/null && command -v zpool >/dev/null || die 'ZFS userspace tools unavailable'
  timeout 10 sudo -n zfs version || die 'ZFS userspace cannot report active version'
fi
printf 'Verified native Incus daemon/client: %s\n' "$version"
