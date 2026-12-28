# Guarded Incus `dir` Controlled-Test-Lane Install, Preflight & Rollback Handoff (CJ)

Before sealing a disposable host with retained loop media, follow the [fixed media commissioning handoff](FIXED_MEDIA.md).

Target scope: **Controlled two-repo, one-slot disposable turnover qualification (`controlled_test_lane`)** on two distinct disposable logical hosts (`host_a`, `host_b`) and two private test repositories (`repo_a`, `repo_b`), shared runner cap `1`, warm idle `0`.

> **Default-off invariant:** Every template, binary, and systemd unit ships strictly default-off (`enable_custody: false`, `enable_fence: false`, `enable_dir_owner: false`, `enable_intake_broker: false`, static systemd units with `Restart=no`). Do **not** activate live scaling on production pools or arbitrary shared-CI workflows.
>
> **Lane separation:** This candidate supports qualification of the **controlled test lane** (explicitly pinned numeric test `allowed_workflow_ids`) ONLY. Arbitrary shared-CI workflows (`shared_ci_arbitrary_workflows`) remain hard-held by code because stock `actions/runner` runs `Runner.Listener` and workflow steps under the same UID (`1001`) with access to `.credentials_rsaparams`. An egress allowlist is **not** credential isolation.
>
> **Evidence boundary:** Preflight (`disposable_installed_readiness`), local Go race tests (`local_go_race_test`), and mock Python unit tests (`mock_unit_test`) **never** count as disposable installed turnover.

---

## Independent egress continuity gate

**The inherited-namespace dir launch is held.** The private daemon inherits the launching service's network and user namespaces. Its unit retains `CAP_NET_ADMIN` and `CAP_SYS_ADMIN` for Incus. The guarded dir payload gives Incus a managed bridged veth. Incus 7.0.2 can attach and detach the host end. MAC filtering and port isolation constrain traffic on that bridge. They do not delegate exclusive ownership of the attachment or exclude another routed path. Neither a current table view, a loss-prone nftables event stream, a namespace inode read, nor a signer pin supplies that lifetime invariant. [Incus 7.0.2 bridge attachment](https://github.com/lxc/incus/blob/v7.0.2/internal/server/device/nic_bridged.go) · [Linux network namespace scope](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) · [Linux namespace privileges](https://man7.org/linux/man-pages/man7/user_namespaces.7.html) · [Netlink delivery limits](https://man7.org/linux/man-pages/man7/netlink.7.html)

The missing primitive is a one-use pre-exec handoff into an independently retained private path, with the guest and private daemon unable to get a network interface, socket descriptor, or route outside that path until the original intake is sealed. This is missing from the bundled ext4 dir launcher and Incus bridge lifecycle. Linux provides namespace isolation, but a fresh namespace alone cannot establish the invariant if a launcher or daemon can reattach an uplink or pass a network descriptor into it. The local test environment denied creation of a disposable user+network namespace with `EPERM`. No privileged path prototype was qualified here. [Linux namespace transitions](https://manpages.debian.org/trixie/manpages-dev/setns.2.en.html)

The standalone ext4 prototype below gives the trusted parent the exact capsule descriptors before exec. It uses a descriptor handoff to a fixed broker relay, avoiding an externally linked veth. The older generic paused launcher requires ZFS and uses a routed host-side veth with sampled rechecks. The prototype keeps its ext4 allocation under the existing independent storage custody contract and keeps the attachment handles in the guardian.

After the path is enforced, authenticate the exact pending stock runner ID from the managed stock instance read using an independent read credential and exact repo/pool and owner-generation bindings. Have the path owner advance durable boot-bound state outside the writer's restore domain. Keep the signing key separately with access only to authoritative lease evidence, not a broker-provided interval. A lost or ambiguous interval has no replacement lease. A previously verified complete interval can be read back for the same original. Only CJ's accepted primitive and two-host disposable exercise can qualify an installed issuer.

The authority accepts only the read operation `POST /v1/egress/read-continuity` over pinned TLS 1.3 mTLS. The broker and writer have distinct read-only client certificates. The authority resolves an already enrolled lease and authenticates the stock numeric runner binding independently of the request. Its signing key stays in the independent authority's trust domain, outside the broker host's credential mounts and readable process/file space. In particular, the root-UID broker used for local guest corroboration must have no access to the authority's OS or private key. The owner and writer verify a separately pinned Ed25519 public key. The managed-bridge launcher remains held. The disposable capsule is the guarded owner’s only native attachment.

The v2 envelope signs the canonical `ContinuityStatement` JSON under `garm-dir-egress-continuity-sign/v2` followed by a NUL byte. The response is canonical compact JSON, with the exact request echoed, including a fresh challenge, allocation digest, numeric runner ID and name, boot, owner incarnation and scope, native policy digest, commissioned enforcement manifest digest, and single-use lease ID. The authority retains a monotonic boot-bound start and coverage record for that exact boundary before translating it to UTC. A lease cannot be recreated or rebound; an unknown interval or clock mapping holds. The enforcement manifest must name the private path, interface/namespace identities, exact broker endpoint, and controlled policy. A signature only authenticates evidence from the commissioned mechanism.

On a qualified attachment, normal stock CREATE records an independent opening proof with the broker commission before bootstrap and START. At the actual START claim the writer reads the same lease directly through a fresh challenge. Settlement retains independently signed opening and closing evidence with the same lease origin, covering through closed intake. The settlement checkpoint includes the evidence digest. Before STOP, DELETE, and a new release the writer checks the exact retained opening and closing evidence against its pinned key and immutable commission. A broker-only fence or an old snapshot digest holds. Recovery can read the same previously anchored, complete proof after authority loss and can finish the original pending commit. It cannot open a new lease or finalize an incomplete interval. Process termination and independently verified storage retirement still follow their separate gates.

For on-demand **generation-backed** enrollment, the unallocated writer lane template keeps a positive policy generation but does not supply an exclusion-policy hash or pre-bind a continuity lease. Configure its independently pinned guardian and the protected host-birth service. The provisioner sets `require_generation_policy: true` and omits `exclusion_policy_sha256` for that host. Protected birth must return the measured policy hash for the exact allocation before the provisioner can request attachment. The writer then verifies the matching custody evidence and current fence and derives the exact continuity pin. Do not put an anticipated or fixture hash in a live config. Already allocated, fixed, or retained routes still require their exact existing measured policy hash.

## Paused ext4 capsule and stock owner

`capacity-dir-egress-authority` is a separate disposable launch path. It consumes a subordinate ID block and starts a pinned nspawn in private user, PID, mount and network namespaces with the checked read-only runtime and one idmapped ext4 state export. The trusted PID1 creates the internal `garmintake0` bridge from an initially loopback-only namespace and binds the fixed TCP listener there. It passes only that listener descriptor to the guardian over a one-use local control socket. The guardian checks the paused peer's UID/GID maps, executable, pidfd, netns ownership and `SIOCGSKNS` on the received socket. It starts the fixed broker relay and syncs the one-use lease and attachment records before allowing PID1 to exec Incus. There is no uplink veth or host route. Capsule TCP bytes reach only the pinned mTLS broker relay. The control socket is closed before Incus execs. [Debian 13 nspawn](https://manpages.debian.org/trixie/systemd-container/systemd-nspawn.1.en.html) · [Linux socket namespace check](https://sources.debian.org/src/linux/6.12.8-1/net/socket.c)

Before the descriptor handoff, PID1 installs a synchronized seccomp filter inherited by Incus and the guest process tree. It allows the capsule's namespace-local IP, Unix, packet and netlink socket families and blocks other families such as VSOCK, alternate syscall ABIs and the io_uring entry points. The stage exits before attachment if the kernel refuses the filter. [Linux seccomp filter inheritance](https://www.kernel.org/doc/html/latest/userspace-api/seccomp_filter.html)

The proof issuer checks the Incus executable and exact Unix peer and compares its authenticated identity to the enrolled allocation. It independently reads the pending numeric runner from the managed stock source and checks the current generation at the pinned fence before release and on proof reads. It emits the existing v2 wire format only for the configured allocation, runner, boot, owner and policy. Broker and writer have separate mTLS read-only pins. The kernel isolation and guardian-held listener establish the path. PID lifetime and boot checks corroborate it. Authority or relay loss closes the path. A restart cannot reuse the allocation or lease or reconstruct an interval from the journal. The broker's previously anchored, independently verified v2 closing proof remains eligible for exact readback under the existing writer rules.

The capsule is wired to the normal stock owner. The owner reads the live attachment over a dedicated loopback mTLS role, pins the mapped Incus peer and process, and consumes one pool and image intent under the current generation fence. The broker and writer cannot use the owner route. The stock CREATE submits the exact GARM runner name and numeric ID. The guardian independently reads the pending record and syncs its one stock registration before issuing opening continuity evidence. GitHub assignment still binds the actual job and attempt after START.

Use the first steps as a disposable attachment smoke test with writer activation off. Advance to turnover only with the reviewed guardian, owner, intake broker and independent custody configuration already accepted. Keep credentials, journals and artifacts tied to the exact #915 head recorded in [#907](https://github.com/ShortCipher5/garm-capacity-controller/issues/907).

1. Build `capacity-dir-egress-authority`, `capacity-dir-egress-stage`, `capacity-dir-intake-broker` and `capacity-native-image` from the same exact revision. Stage a root-owned Debian 13 runtime with stock Incus 7.0.2 at `/usr/libexec/incus/incusd`, the stage at `/usr/lib/garm-capacity/dir-egress-stage`, `/usr/bin/ip`, `/usr/lib/os-release`, and the approved LXC library and runtime dependencies. Use the [runtime manifest format](../../internal/nativeimage/manifest.go) with `version` set to `dir-capsule-runtime/v1`, `incus_version` set to `7.0.2`, and `zfs_version` empty. Have the manifest digest reviewed independently. Use `capacity-native-image -dir-capsule -source <staged-root> -manifest <manifest.json> -destination <new-build-directory> -mkfs <mke2fs> -mkfs-sha256 <pin> -helper <capacity-native-image> -helper-sha256 <pin>` to build two matching ext4 images. Mount `runtime.raw` with `ro,nosuid,nodev` and no submounts on the disposable replica. Install the host launcher and broker under `/usr/libexec/garm-capacity/` there.
   - The Incus 7.0.2 daemon checks six executables before initializing: `ip` (`iproute2`), `rsync` (`rsync`), `setfattr` (`attr`), `tar` (`tar`), `unsquashfs` (`squashfs-tools`), and `xz` (`xz-utils`). Include the executable bytes and their dependencies from the reviewed signed Debian closure, not from the outer host. Check package files against the staged inventory: an APT plan computed against a populated package status may omit Essential or already-installed programs such as `tar` when staging an otherwise empty root. Inventory validation requires these helpers to resolve within the image under `PATH=/usr/sbin:/usr/bin:/sbin:/bin`; executable presence alone is not daemon readiness. Verify the exact reproducible image boots on the disposable host.
   - Stage `/etc/group` and `/etc/passwd` from the signed Debian `base-passwd` archive's `/usr/share/base-passwd/{group,passwd}.master` files. The guarded stage passes `--group=root`; the local endpoint needs exactly one `root` group (GID 0) and the image must have exactly one `root` user (UID and GID 0). Preserve the image-owned base entries; do not copy the outer host's accounts, shadow, or subordinate-ID files. For deterministic name lookup, provide `/etc/nsswitch.conf` from the reviewed Debian `libc-bin` template with explicit `passwd: files` and `group: files` (a trailing `systemd` after `files` is accepted, with no action overrides on those lines). Include all three as root-owned direct mode `0444` files, hash the actual staged bytes, and check local lookups in the disposable capsule. This does not configure host subordinate IDs or replace the guarded boot test.
2. Commission a fresh expendable ext4 source under independent storage custody. Run the trusted guardian in the enrolled host mount namespace so it can verify the original loop, mount and backing identities before export. It then compares the actual capsule export's device and inode before exec. Use an empty source, except for empty `lost+found` and the original pre-enrolled Incus server certificate and private key under `incus/`. The stage refuses an existing database, pool contents, or extra objects. Match the allocation's native server key, origin and scope to that daemon and project. Allocate a dedicated disjoint nspawn range under `garm-capacity-native` in `/etc/subuid` and `/etc/subgid` with matching UID and GID ranges. Create root-owned mode 0700 `/var/lib/garm-dir-egress-authority` and its `subordinate-ids` directory outside writer backups and rollback. Retain these records and range reservations.
3. Copy the [authority template](config/dir-egress-authority.json.template) to `/etc/garm-dir-egress-authority/authority.json`. Fill the exact allocation, original numeric runner and name, managed stock read endpoint and pin, generation fence endpoint and pin with an authorized fence reader, runtime hashes, lease ID, proof listener and certificate pins. `capsule.broker_prefix` is the first usable private IPv4 address of a /30. The protected guest derives the second address from the pinned proxy and configures only that connected subnet, with no default gateway. Use a separate authority seed and separate TLS identities. Keep all authority keys and state outside the broker unit's mounts. Keep the broker and writer out of the authority's process and host-namespace administration. Trusted host root and the kernel own that boundary.
4. Add the [disposable broker systemd drop-in](systemd/dir-intake-broker-capsule.conf.template) on Debian 13 (systemd 257). It gives the broker a private PID namespace and limits its socket families to IP, which blocks access to host Unix services and cross-process mount aliases. The base unit drops all capabilities and masks the authority paths. In the disposable broker config, set `proxy_listen` and the enrollment's `no_direct_path_egress.host_transit_ip` and `broker_port` to the capsule's internal listener. Enable dynamic commissioning with numeric `runner_id` zero so the broker can listen before capsule release. Set `capsule_relay.listen` to the private address named by `enrollment.relay_address` on the authority. Set the relay listener's `tls` certificate files and pin the authority relay client's certificate in `guardian_spki_sha256`. The broker serves its proxy over this mTLS listener. Use the `pin` command to enroll the authority public key, lease and enforcement hash and pin its TLS server certificate for both read clients. Keep writer activation off. [systemd 257 service isolation](https://www.freedesktop.org/software/systemd/man/257/systemd.exec.html)
5. For standalone signing smoke, configure an exact pending stock record. For stock owner integration, leave the runner ID zero and name empty and use the explicit launcher opt-in after setting `enable_disposable_authority` in the private config. Verify the retained enrollment and attachment records and confirm the only listener reachable outside the guest's isolated internal bridge is the fixed broker relay. Attempt direct traffic, wrong relay cert, wrong generation/challenge, and a restart on independent fresh disposable allocations. Collect read-only v2 replies for the exact original without changing the normal owner. A configured signer or the pin command alone is not live evidence.

### Additional inputs for the stock owner

- Enroll `storage_layout: "paused-capsule-pool/v1"` with identical allocation bytes across the writer, owner, guardian, broker, generation fence and custodian. Set the policy bridge to `garmintake0`, `native_sha256` to the staged Incus digest and `launcher_sha256` to the paused stage digest. Pin the guest's separately built protected-init in the approved image descriptor. Incus sees the empty dir pool source at `/var/lib/garm-dir-capsule/pool`. The custodian and broker verify `pool/containers/<original>/rootfs` under the host's enrolled ext4 source.
- Match `capsule.native_hostname` to the owner's `native_server_name`. Commission an empty, dedicated top-level slice such as `garmdirpilot.slice` and pin the independent BPF device filter on its exact cgroup inode. Use the allocation's domain ID for the device pin birth. Set `capsule.daemon_slice`, `capsule.apparmor_profile`, `enrollment.storage_platform` and `enrollment.exclusion_policy_sha256` to the actual commissioned values. The guardian checks the empty slice before launch and the enforcing AppArmor label, bounded capabilities, private backing mask and original export before private Incus exec. Permit the pinned stage's `changeprofile` operation before no-new-privileges is set. The configured backing directory is `/var/lib/garm-dir-custody/backing`.
- Give the guardian `native_owner` with a loopback `listen`, separate server `tls`, `owner_spki_sha256` and `settlement_reader_spki_sha256`. Give the owner `capsule_attachment` with the matching `endpoint`, `server_spki_sha256` and owner-only client `tls`. Give the intake broker `capsule_relay.settlement` with the same endpoint and server pin and its distinct settlement reader `tls`. That role can read only the corroborating digest from the exact original guest root in the guardian's host mount namespace. It cannot register, obtain native access or issue egress evidence. Keep `require_local_settlement` true on the broker and owner.
- Render the owner unit using its exact allocation and config. Review and load `garm-dir-capsule-owner` in enforce mode. The profile must permit the original mapped Incus Unix socket, scoped procfs and cgroup observations, original ext4 source reads and owner journal. Deny the guardian's key and state directories, the backing directory, loop devices and other native sockets, especially the host system bus, profile transitions, privileged devices and mount/network administration. Owner startup checks its enforced profile, no-new-privileges, capability bounds and denial of the guardian and backing directories. Keep the owner in the enrolled host mount namespace. A mount-private copy cannot validate the original statx mount IDs.
- The independent storage custodian still needs a separately commissioned enforcer that excludes competing exports, backing opens and loop rebinds through retirement and a retained checkpoint outside writer rollback. Verify the actual enforced boundary through normal retirement. A signed permit, bounded owner or empty capsule scope alone cannot establish physical storage retirement.

Before calling the guardian or commissioning the broker, the writer durably binds the existing grant to the canonical stock CREATE and authenticated registration. The grant still accounts for one slot and cannot be revoked or expired while that binding is pending. The gateway retries the same request within the original provider invocation for up to 15 seconds after a retryable failure. This gives a transient writer interruption time to clear before stock GARM enters CREATE cleanup. If preparation fails or the writer restarts before admission, retry only the same stock CREATE while the managed source still authenticates that instance UUID and numeric runner and the enrolled owner and writer generations remain current. The original grant can be consumed after its issuance window, with fresh placement, custody, headroom and START checks. After admission, use exact original readback. If stock has removed or replaced the registration, the grant has been superseded, or the owner or writer authority has changed, leave the allocation charged for operator reconciliation. Never reset the guardian's registration, replay old bootstrap credentials or use an older writer snapshot to clear a pending binding.

Once the broker has closed intake and settled accepted work, the owner records the original DELETE and retained kernel termination proof. It then requests the unforced stock Incus shutdown once and reads its original pidfd. A missing shutdown ACK is held unless that exact process ends. The independent custodian must still confirm loop removal and backing retirement. The writer uses the broker's anchored local-settlement digest after the original root is gone and commits release only against the exact retained receipts. [Incus 7.0.2 shutdown command](https://github.com/lxc/incus/blob/v7.0.2/cmd/incusd/main_shutdown.go)

```sh
CGO_ENABLED=1 go build -trimpath -o /tmp/garm-dir-bin/ ./cmd/capacity-dir-egress-authority ./cmd/capacity-dir-egress-stage ./cmd/capacity-dir-intake-broker ./cmd/capacity-native-image
capacity-dir-egress-authority pin /etc/garm-dir-egress-authority/authority.json
capacity-dir-egress-authority serve --allow-disposable-dir-egress /etc/garm-dir-egress-authority/authority.json
```

Local namespace creation failed at `unshare(CLONE_NEWUSER|CLONE_NEWNET)` with `EPERM`; the workspace restricts namespace creation. Native capsule creation needs permission for user namespace creation and `CAP_SYS_ADMIN` in the namespace owning the new network/mount namespaces. The socket check on a local TCP listener also returned `EPERM` from `ioctl(SIOCGSKNS)`, which needs `CAP_NET_ADMIN` in the socket network namespace's owning user namespace. The stage's internal bridge operations require `CAP_NET_ADMIN` inside the capsule. The idmapped bind needs a systemd-nspawn build with idmap support and mount authority on the disposable host. Failures retain the birth and keep signing held. [Linux 6.12 SIOCGSKNS privilege check](https://sources.debian.org/src/linux/6.12.8-1/net/socket.c)

For rollback, first pause new grants. Stop proof issuance and close the relay without trying another launch from the same allocation. The optional service template uses `KillMode=process` so shutting down the guardian does not signal an ambiguous capsule. Preserve its process, mount, epoch and proof records if a guest may have run. Retain any settled proof and original release receipt outside writer rollback. Use the normal rollback dry-run and the separately reviewed physical retirement path. Do not reset the native UID range, delete a held journal, or enable the legacy bridge lane.

## 1. Pinned Platform, Versions & Binaries

Verify on **both** disposable logical hosts (`host_a`, `host_b`):

| Component | Required Value | Verification Command |
| --- | --- | --- |
| OS | Debian 13 | `cat /etc/os-release` (`ID=debian`, `VERSION_ID="13"`) |
| Kernel | Linux `6.12.*` | `uname -r` |
| Cgroups | `cgroup2fs` | `stat -fc %T /sys/fs/cgroup` |
| Outer & inner FS | local `ext4` | `findmnt --target "$BACKING_DIR" -o TARGET,SOURCE,FSTYPE,PROPAGATION` and `--target "$PRIVATE_MOUNT"` |
| Incus client & daemon | stock `7.0.2` | `incus version` |
| GARM | stock `v0.2.2` | `garm-cli --version` / server version |
| Stock `actions/runner` release | `2.338.2` (`v2.338.2`, 2026-10-26) | `actions-runner-linux-x64-2.338.2.tar.gz` SHA-256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40` (`arm64`: `670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945`) |
| Stock `actions/runner` protocol profile | `github-actions-jit-v2-v1/2.338.2` | Exact SHA-256 inventory in `protectedboot.ImageDescriptor` + `capacity-dir-intake-broker preflight` registration/runtime eligibility |

Build from the exact candidate git commit SHA (with `CGO_ENABLED=1` on Debian 13/amd64) and record `sha256sum` of every installed binary:

```sh
git rev-parse HEAD
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-native-domain ./cmd/capacity-native-domain
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-custodian ./cmd/capacity-dir-custodian
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-fence ./cmd/capacity-dir-fence
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-dir-intake-broker ./cmd/capacity-dir-intake-broker
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-tier1-writer ./cmd/capacity-tier1-writer
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-protected-boot ./cmd/capacity-protected-boot
CGO_ENABLED=1 go build -trimpath -o /usr/local/sbin/capacity-ledger ./cmd/capacity-ledger
sha256sum /usr/local/sbin/capacity-{native-domain,dir-custodian,dir-fence,dir-intake-broker,tier1-writer,protected-boot,ledger}
```

---

## 2. Artifacts, Guest Image & Trust Inputs

### 2.1 Guest Image Requirements (Pinned Stock `actions/runner`)
Inside the disposable container image (never modifying system `/etc/ssl/certs`):
1. `/usr/lib/garm-capacity/protected-init` (`0755`, root:root) — compiled `capacity-protected-boot`, SHA-256 pinned in `ImageDescriptor.InitSHA256 == LauncherSHA256`.
2. `/opt/actions-runner/{bin,externals}` — stock `actions/runner` `2.338.2` (verified archive SHA-256 `baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40` for `linux-x64` or `670adb2f268fe21dcbb58b3db0e0aa9d5b3bddfe2c651481336e561ff86de945` for `linux-arm64`), root-owned, non-writable, no symlinks/setuid, exact SHA-256 map in `ImageDescriptor.Files` & `BundleDigest`.
3. `/var/lib/garm-capacity/.protected-runner-layout` and `/run/garm-capacity/.protected-runner-layout` — root-owned `0600` layout markers.
4. `/etc/garm-capacity/broker-control-plane-ca.pem` (`0444`, root:root) and `/etc/garm-capacity/launch.json` (`0600`, root:root) are **NOT placed manually**; they are commissioned automatically during normal stock `CREATE` (`capacity-tier1-writer` -> `POST /v1/intake/commission` on `capacity-dir-intake-broker`), persisted durably in SQLite (`guarded_dir_broker_commissions`) BEFORE `START`, and delivered + cryptographically verified inside the stopped guest by `nativeapi.DeliverBootstrap` (`broker-control-plane-ca.pem` `0444` verified for exact SHA-256 and critical Name Constraints, followed by `launch.json` carrying bound `mediation` and `jit`).
5. Bound guest mediation fields written into `/etc/garm-capacity/launch.json` by stock `CREATE` commissioning:
   - `"protocol_profile": "github-actions-jit-v2-v1/2.338.2"`
   - `"runner_arch": "x64"` (or `"arm64"`)
   - `"runner_archive_sha256": "baebf204307bac6193480852732f0aba2ae97b6c5597c244f4d5558390147c40"` (matching `runner_arch`)
   - `"workflow_lane": "controlled_test_lane"`
   - `"allowed_workflow_ids": [<numeric_workflow_id>]` (sorted positive integers)
   - `"proxy_url": "http://<host_transit_ip>:<broker_port>"`
   - `"ca_path": "/etc/garm-capacity/broker-control-plane-ca.pem"`
   - `"ca_sha256": "<64-hex>"`
   - `"ca_pem": "<public per-runner Name-Constrained CA PEM>"`
   - `"control_plane_hosts": ["broker.actions.githubusercontent.com", ...]`
   - `"no_proxy": "localhost,127.0.0.1"`
   `protectedinit.Boot()` verifies the delivered CA's critical X.509 Name Constraints and digest, then launches `Runner.Listener` with `HTTPS_PROXY`, `https_proxy`, `NO_PROXY`, `SSL_CERT_FILE=/etc/garm-capacity/broker-control-plane-ca.pem`, and `SSL_CERT_DIR=/nonexistent` (zero system TLS store modification). Missing broker commissioning holds `START` with zero unmanaged fallback.

### 2.2 Host Policies & Config Templates
Install templates from `deploy/guarded-dir/` on **each** disposable host (distinct values per host, distinct private keys/SPKIs per role, zero credential sharing):

Template keys are exact: every decoder is strict (unknown or `null` pointer-struct fields are rejected), so the shipped `*.json.template` files are rendered, never edited by guesswork. The writer route pins decode as `owner_public_key_hex` / `storage_public_key_hex` (GuardedDirRoute); anchor/keeper clients decode `custodian_spki_sha256` (writeranchor.ClientConfig); every TLS block decodes `ca` / `certificate` / `key` (securefiles.TLSFiles). `deploy/guarded-dir/renderdisposable` renders a complete two-host disposable example from these templates with synthetic credentials and host-measured identities, and CI (`deploy/guarded-dir/test_disposable_example.py`) exercises the real read-only entry points (owner preflight, custodian/fence/intake/exclusion preflight, onboard check, dir acceptance/allocation checks, writer config validation, egress `pin`) against that rendered tree — valid JSON alone is not a pass.

- AppArmor profile: `deploy/guarded-dir/apparmor/garm-dir-private-daemon.profile.template` (enforce mode)
- BPF cgroup device filter: installed on the private daemon cgroup via `nativedevice.InstallDirDaemonFilter`
- Supplemental no-direct-path nftables rules and point-in-time diagnostic: `deploy/guarded-dir/nftables/garm-dir-mediated-egress.nft.template` loaded via `nft -f` (permits ONLY `guest_ip -> host_transit_ip:broker_port` TCP in `host_input` + established/related return in `host_output`; drops ALL forwarded traffic in `transit`)
- Service configs (mode `0600`, root-owned):
  - `deploy/guarded-dir/config/dir-custodian.json.template`
  - `deploy/guarded-dir/config/dir-fence.json.template` (anchor on separate `st_dev` / restore domain)
  - `deploy/guarded-dir/config/dir-intake-broker.json.template` (anchor outside writer restore domain; `workflow_lane: "controlled_test_lane"`, exact numeric `allowed_workflow_ids`, pinned `mediation_ca_sha256`, exact `no_direct_path_egress`)
  - `deploy/guarded-dir/config/dir-owner.json.template`
  - `deploy/guarded-dir/config/tier1-writer-dir.json.template`
- Static systemd units: `deploy/guarded-dir/systemd/*.service.template`

### 2.3 Trust Inputs Checklist (Per Role, Never Shared)

The #915 pilot covered in this section requires one prepared allocation per run. Each allocation has its own staged storage, owner domain, custody enrollment, intake authority and generation fence. Its regression `TestStockDirProviderTwoRepositoryTurnover` exercises three manually prepared allocations, retained charges after an interrupted stock CREATE and exactly one release per original. Use the separate unattended procedure for the writer and per-host provisioners with zero prepared replacements, two approved stock repositories and the A → B → A turnover. [Unattended qualification and recovery](OPERATOR_RUNBOOK.md#fleet-console-and-disposable-upgrade)

---

## 3. Read-Only Preflight & Provisioning After Qualification

Run `capacity-native-domain --check-dir-owner-config --dir-owner-config="$OWNER_CONFIG"` or the aggregate preflight below on the disposable image first. The inherited-namespace configuration reports `status: "observation_only"` and `independent_egress_attachment_unavailable`. For the capsule, the owner reports `egress.transport: "paused_private_capsule"` and requires the exact live guardian attachment, approved artifacts and storage confinement. The old namespace inodes remain diagnostic. Inspect the platform separately as a trusted host operator. The outcome verifier needs ready owner egress preflight for both exact hosts.

Stop on any hold. The remainder of this section and the turnover runbook require the qualified capsule path and independent custody. Provision each independent store once and preserve all existing journals.
```sh
capacity-dir-custodian provision /etc/garm-dir/dir-custodian.json
capacity-dir-fence provision /etc/garm-dir/dir-fence.json
capacity-dir-intake-broker provision-ca /etc/garm-dir/dir-intake-broker.json
# Pin returned mediation_ca_sha256 into dir-intake-broker.json (with allow_dynamic_commission=true
# and require_continuity=true). The nftables table is supplemental. Only start the broker
# after the independent boundary has been commissioned for the exact allocation.
capacity-dir-intake-broker provision /etc/garm-dir/dir-intake-broker.json
```

Run the strictly read-only readiness gate across both hosts and writer:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode preflight \
  --output /var/lib/garm-dir-acceptance/readiness.json
```

**Expected readiness after qualifying the replacement attachment (`disposable_installed_readiness`):**
- `"result": "ready"`, `"ready": true`, `"hold_reasons": []`
- `"executed": false`, `"passed": false` (preflight NEVER claims executed or passed)
- Both hosts report `runner_release: "2.338.2"`, `protocol_profile: "github-actions-jit-v2-v1/2.338.2"`, `registration_eligible: true`, `runtime_eligible: true`, `inventory_complete: true`, `live_assignment_certified: false` (live assignment is only proven by actual installed turnover, never API preflight), `mediation_ca_verified: true`, `continuity_required: true`, `continuity_authority_configured: true` (configuration readiness only, with `egress_snapshot_healthy` diagnostic), `workflow_lane: "controlled_test_lane"`, platform custody `ready`, fence `ready`, host onboarding `eligible_for_shared_scaling: true` bound to the exact host with no `missing_items`, independent storage exclusion authority `ready_for_exclusion_authority` (an observation-only authority never qualifies a host), writer `activated: true, fenced: false, retirement_custody_ready: true`. The manifest must name the onboarding and exclusion configs for BOTH hosts; omitting either holds readiness.
- If any hold appears (`unapproved_runner_release`, `runner_release_not_accepted_by_github`, `runner_release_registration_deprecated`, `runner_release_runtime_deprecated`, `github_runners_inventory_incomplete`, `same_name_runner_conflict`, `registered_runner_id_not_found`, `runner_archive_checksum_mismatch`, `controlled_test_workflow_not_active:...`, `mediation_ca_unverified`, `independent_egress_continuity_authority_unconfigured`, `arbitrary_workflows_require_listener_worker_credential_isolation`, `enforced_runner_intake_closure`, etc.), STOP and resolve before enabling any disposable opt-in flag.

---

For rollback, pause future grants using the existing writer operator command and retain the writer, broker, custodian and any independent authority records. Keep the owner disabled for new births. Leave running originals and incomplete charges available for exact recovery. Preserve already settled proof and release tombstones. Do not restore the old snapshot signer or reopen a lease after a restart.

## 4. Controlled Two-Repo Cap-1 Turnover & Required Evidence

Initialize the manifest-bound observed-outcome template:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode init-outcome-template \
  --output /var/lib/garm-dir-acceptance/observed.json
```

Execute on the two disposable hosts (shared group cap `1`, warm idle `0`, manual stock GARM repo/pool registration, only the pinned controlled test workflows):

1. **Baseline:** Capture `capacity-tier1-writer status`: `activated: true, fenced: false, retirement_custody_ready: true`, `group_runners: 0, pool_a_runners: 0, pool_b_runners: 0`.
2. **A runs & owns the sole slot:** Trigger the pinned test workflow on repo A and repo B. Record:
   - `a_active`: host A, repo A, pool A, exact `allocation_sha256`, `original_sha256`, `request_key`, numeric `runner_id`, `create_claim`, `start_claim`, `broker_commissioned_before_start: true`, `create_count: 1`, `start_count: 1`, `pool_a_runners: 1`, `pool_b_runners: 0`, `group_runners: 1`.
3. **B waits:** While A holds the slot (`a_active.started_at <= observed_waiting_at <= a_release.released_at`), record `b_waiting`: host B, repo B, pool B, `pool_b_runners: 0`, `group_runners: 1`, `host_b_create_count: 0`, `reason: "shared_group_cap_reached"`.
4. **A's actual post-START assignment & completion:** Record `a_job`: numeric `repository_numeric_id`, pinned `workflow_id`, `run_id`, `run_attempt`, `job_id`, exact `runner_id == a_active.runner_id`, `assigned_at >= a_active.started_at`, `completed_at >= assigned_at`, `status: "completed"`.
5. **A's intake seals & settles:** Record `a_intake_fence`: `version: "garm-native-dir-intake-fence/v1"`, `broker_state: "settled"`, `accepted_assignment_count: 1`, `completion_committed: true`, `mediated_egress_verified: true`, `mediation_ca_verified: true`, `continuity_verified: true`, `continuity_digest` (64-hex), the v2 `continuity_version`, `continuity_mechanism`, `continuity_lease_id`, `continuity_enforcement_sha256`, `continuity_started_at` before START and `continuity_through` at or after closure. Retain the two signed envelopes, writer commission and independently enrolled public identity for review. Also record matching `original_sha256`/`allocation_sha256`/`runner_id`/job IDs, `local_settlement_sha256`, `anchor_epoch >= 2`, `closed_at >= a_job.completed_at`, fresh validity window `(0, 10]s`.
6. **A's original process & storage retire:**
   - `a_process_retirement`: matching `original_sha256`/`allocation_sha256`, `stop_claim`, `delete_claim`, `delete_operation`, `delete_outcome: "succeeded"`, `pid_namespace_ended: true`, `cgroup_removed: true`, `stop_count: 1`, `delete_count: 1`, `completed_at >= a_intake_fence.closed_at`.
   - `a_storage_retirement`: matching `original_sha256`/`allocation_sha256` (which binds the enrolled `device_mapper` identity)/`policy_generation`/`exclusion_policy_sha256`/`delete_claim`/`delete_operation`, `loop_result: "original_loop_removed_unbound_zero_openers"`, `backing_result: "original_single_link_removed_and_closed"`, `surviving_references_result: "no_surviving_handle_reference_observed"` (corroborating `/proc/<pid>/{fd,maps}` scan immediately before unlink, failing closed on incomplete `statx` or unreadable tables; continuous exclusion is enforced by the commissioned platform boundary), `physical_withdraw_count: 1`, matching `receipt_checkpoint_sha256 == independent_custodian_checkpoint_sha256`, `completed_at >= a_intake_fence.closed_at`. These strings must equal the signed `nativeidentity.DirStorageRetirement` receipt constants; a bare DELETE ack, a successful unlink/close, or a missing pathname is not retirement evidence.
7. **Exactly one atomic release:** Record `a_release`: matching `original_sha256`/`request_key`, `release_id`, `release_count: 1`, `released_at >= max(process.completed_at, storage.completed_at)`, `post_release_pool_a_runners: 0`, `post_release_group_runners: 0`.
   Bind the writer-side receipts in `controller_receipts.host_a`: the placement receipt digest (`placement_receipt_sha256`), the atomic release receipt (`release_receipt_sha256`, `release_id`, `released_original_sha256`, `released_request_key`), and the custodian terminal receipt (`storage_terminal_record_sha256`, `custodian_checkpoint_sha256`, `storage_delete_claim`, `storage_delete_operation`). `controller_receipts.host_b` binds host B's placement receipt to its `allocation_sha256`/`original_sha256`/`request_key`. The verifier rejects any digest that does not match the corresponding turnover identity.
8. **B starts strictly afterward:** Record `b_started`: host B, repo B, pool B, distinct `allocation_sha256`/`original_sha256`/`request_key`/`runner_id`/`create_claim`/`start_claim`, `create_count: 1`, `start_count: 1`, `pool_a_runners: 0`, `pool_b_runners: 1`, `group_runners: 1`, `started_at >= a_release.released_at`.
9. **Mandatory failure injections (on fresh disposable fixtures):**
   - `lost_ack`: Drop an acknowledgement (`spend_ack` / `intake_fence_ack` / `storage_receipt_ack` / `native_create_ack`); verify exact readback recovery (`reconciled_via_readback: true`, `same_operation_id_preserved: true`, `unauthorized_physical_writes: 0`, `false_releases: 0`, `charge_preserved_while_ambiguous: true`, `final_release_count` in `{0, 1}`).
   - `restart_restore`: Restart controller and restore an older writer backup epoch; verify independent generation fence rejects rollback (`current_fence_epoch > restored_stale_writer_epoch >= 1`, `rollback_rejected: true`, `second_physical_attempt_blocked: true`, `unauthorized_physical_writes: 0`, `false_releases: 0`, `charge_preserved_while_ambiguous: true`, `final_release_count` in `{0, 1}`).

On each disposable host, attempt out-of-band direct GitHub access and path creation or rebinding from the guest, broker and owner roles while the original runs. Interrupt the authority and attempt restore/restart and wrong-generation reuse. Verify that an active run with incomplete continuity stays charged even with healthy nftables snapshots, and that an already settled original can recover only its exact retained result. Inspect actual namespace ownership, authority credential access, and retained records. The outcome script checks submitted record shape and ordering. CJ must authenticate the source artifacts and confirm the enforced platform behavior before accepting the result.

Local source checks cover refusal before native daemon birth, both readiness surfaces, the pinned loopback continuity client, wrong boot/owner/policy and lease restart, broker-only signatures, healthy snapshots with a partial interval, lost authority at START, recovery after independently verified settlement, and one release through the stock provider. The separate stock provider two-repo fixture checks shared-cap reuse. Run `go test -race ./internal/dirintake ./internal/tier1writer ./cmd/capacity-dir-intake-broker` and `python3 -B -m unittest discover -s qualification/guardeddir -p 'test_*.py'`. Neither uses the disposable hosts.

Set `"template_status": "observed_complete"` and verify strictly:
```sh
python3 qualification/guardeddir/run_acceptance.py \
  --manifest /etc/garm-dir/acceptance-manifest.json \
  --mode verify-outcome \
  --evidence /var/lib/garm-dir-acceptance/observed.json \
  --output /var/lib/garm-dir-acceptance/verification.json
```

---

## 5. Operator Rollback (Zero Charge Erasure)

To halt new placements immediately without erasing occupied/ambiguous charges, journals, or running guests:

```sh
deploy/guarded-dir/rollback-dir-scaling.sh \
  --operator-config /etc/garm-dir/writer-operator.json \
  --output-dir /var/backups/garm-dir-rollback
```

This script:
1. Calls `capacity-tier1-writer pause` to stop new grants/placements first.
2. Captures current writer status, charges, and held originals.
3. Leaves occupied/ambiguous charges, running guests, and independent custodian/fence/intake-broker journals untouched for exact reconciliation.
4. Uses supported SQLite backup facilities only (`capacity-ledger backup` on offline/closed DBs — **never** copy a live WAL `.db` file alone).
5. Stops disposable daemons only after placement is paused and journals are preserved; manual repo/pool cleanup stays in stock GARM v0.2.2.
