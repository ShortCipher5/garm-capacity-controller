# Tier 2 Debian bridge evidence boundary

This path reads and verifies bridge prerequisite evidence; neither verifier
installs packages. It requires a separately qualified, opt-in deployment.
An operator must not substitute a synthetic trust key, a newly computed
manifest pin, a generic shell command or a local APT cache for any input.

1. **Offline source authority.** Verify the complete cooled Debian lock and
   independently held suite/keyring and crypto policy using
   `verify_bridge_dependency_with_static_sqv`. Provide only an independently
   reviewed static helper and its exact source-manifest digest. No helper,
   keyring or runtime is discovered from the target. The stage pins the exact
   inner SQV executable, loader and every loaded DSO to the locked archive;
   the child uses isolated namespaces, sealed descriptors and a bounded reaper.
   Record the verified evidence document's own SHA-256 separately from the
   bytes sent to the controller. Clock/validity or any missing signer refuses.
2. **Target-side witness.** An authenticated controller obtains a challenge
   from the exact pinned SSH inspection. The challenge is not authority.
   The independent root witness validates the configured target ID, local
   Debian 13 amd64, machine ID and Ed25519 SSH host key; verifies the protected
   artifact manifest, commit, static image, UID and isolation profile pins;
   and reads from a single pinned `/var/lib/dpkg` hierarchy with no file/path
   fallback. It stages the request and approved worker as sealed files,
   opens no package network source, and passes only the fixed descriptor
   roles to the child. The child obtains all read-exclusion locks or refuses,
   observes the exact status and clean pending state, then exits. The root
   parent owns the direct pidfd, output and reaper. It signs a result only
   after successful exit, exact source recheck, and fresh lease. Its signing
   key is never passed to the child or controller. Unconfirmed cleanup
   permanently withdraws this process, with no retry; the external service
   owner must stop and reap the scope before accepting a fresh review.
3. **Review vs apply.** Independently configure the exact witness Ed25519
   public key and artifact/source/isolation pins on the controller. Its
   review verifier must validate the canonical short-lived witness against
   the initial authenticated target and independently pinned Debian evidence,
   restage the owner-only local archive and match exact sealed bytes. An
   archive preview is not a prerequisite plan. Only verified absence can
   produce the single-package install review; already-installed matching
   state is diagnostic, and mismatched versions or partial states refuse.
   This review is not dispatch authority. Package locks were released:
   an independently authorized one-shot apply owner must revalidate state,
   archive custody, and exact scope under the actual apply exclusion
   before any physical package-manager write. No replay or recovery by
   retrying an uncertain outcome.

The static worker target is `./cmd/capacity-dpkg-diagnostic` and has no
general CLI. A commissioning build requires linux/amd64, CGO disabled, exact
reviewed commit and independent artifact/source enrollment, a protected
dedicated service UID, executable and non-executable memfd policy, protected
procfs, capability to create the required child namespaces, and explicit
outer process containment. Existing source tests compile and run the actual
worker only against a disposable package database. They do not qualify a
real installed target, namespace policy, signing key, or bridge application.
