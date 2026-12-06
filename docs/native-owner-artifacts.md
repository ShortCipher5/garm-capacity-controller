# Native owner executable artifacts and private configuration check

This is an executable packaging path, not an activation path. The capsule owner
still refuses normal `--capsule-config` execution before reading configuration or
making any host changes. The legacy `deploy/native-domain` unit starts a different
bare-domain mode; do not use it as a capsule unit.

## Build the same-source artifacts

From a reviewed checkout, export the non-runnable Docker target:

```sh
docker build --target native-owner-artifacts --output type=local,dest=./native-owner-out .
(cd native-owner-out && sha256sum --check SHA256SUMS)
```

The target compiles the actual owner, capsule launcher/stage, image/ZFS/egress
helpers, quota reader, protected boot/listener launcher, stock ingress, managed
GARM/writer, gateway, provider and ledger commands. It uses CGO, matching the
canonical SQLite implementation. There is no ENTRYPOINT, installation, service
start, enrollment, key generation or bootstrap during export. The manifest binds
file bytes, not trust: review/pin the checkout and build images independently.
The Dockerfile's existing image tags are not a substitute for deployment digest
pins. The compiled dynamic libc dependencies must be qualified on the destination.

This does **not** include or manufacture Incus, the pinned patched liblxc, systemd
nspawn, ZFS, nftables, IP tools, a native runtime image, runner bundles or credentials.
Those remain separately pinned inputs. Pass the exported command hashes into the
existing image manifest and private capsule configuration. The in-image quota
reader and stage must match their configured exact hashes; the package does not
silently invent a qualified image or overwrite configured paths.

## Inspect the real private configuration without starting it

On the intended host, after placing configuration and TLS files under the existing
root-owned/private-file rules:

```sh
/usr/libexec/garm-capacity/capacity-native-domain \
  --capsule-config=/etc/garm-capacity/capsule.json --check-capsule-config
```

This explicit mode reads the actual config, validates all existing budget/policy/
artifact-path constraints, loads the actual certificate/key pairs and CA, and checks
four distinct owner/controller role fingerprints. It prints only bounded boolean
results and the `local-read-only` mode. It does not print keys, endpoints or config.
It does not contact the controller, create a listener, run helpers, inspect or
change a manager, create datasets/images, or enroll anything.

`configuration_valid` and `tls_roles_valid` describe syntax and local role
material. `retirement_enrollment_supplied` is true only when the named private
enrollment file and its local TLS role pins pass inspection. The live owner
still has to match the enrolled epoch and independently verify the retained
head. `activation_authorized` and `host_qualified` are always false.

For the active Tier 1 path, `capacity-tier1-writer` owns the canonical ledger
and the authenticated owner claim routes. The gateway is stateless in that
mode. The [writer guide](tier1-production-writer.md) lists the enrollment, stock
profile and exact role pins. A capsule systemd rendering and installation path
requires the reviewed filesystem mount contract.

## Read-only diagnostic artifacts

The export also includes `capacity-native-preflight` and
`capacity-native-memory-plan`, with their exact SHA256 entries. The preflight
binary can be installed by an authorized operator at the fixed protected
`/usr/local/libexec/capacity-native-preflight` path required by the separate
onboarding recipe. Exporting it does not install it, grant SSH/sudo access or
run it on a host. Its output remains unqualified. The memory planner reports
configured arithmetic and always exits 3; it cannot authorize execution or
release. No runtime settings or service start is performed by this artifact
target. This joins the reviewed packaging and diagnostic source parents.
