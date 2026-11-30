# Paired custody declarations for a disposable enrollment

Use this **offline diagnostic** before conducting installed writer qualification. A
signed declaration is an accountable statement, not a topology measurement or
an authorization. Nothing reads its output in dispatch. Do not enable writes.

Build with `go build ./cmd/capacity-guarded-custody` or export the standalone
binary via Docker target `guarded-custody-tool`. Do not put either signing key
on the verifier or share them between controller and owner.

1. Independently pin an Ed25519 public signing key (PEM PUBLIC KEY) per role from
   trusted installation inventory. Pin the SHA256 of each DER SPKI and that role's
   enrolled TLS server leaf DER digest. Neither a pin included by the signer nor
   two different names for one storage account is independent evidence.
2. Generate a fresh 32-byte verifier challenge (`openssl rand -hex 32`). Keep it
   and the expected domain/policy digests outside the submissions. A new check
   must use a fresh challenge; this stateless CLI is not a nonce ledger.
3. Each custodian supplies the canonical JSON below, one compact line with no
   trailing newline, using their real values. Controller signs with
   sole_native_writer=false; owner signs true **only after** independent
   operator inspection of socket, services, routes and maintenance access.
   Values state_authority and restore_authority identify the actual independent
   durable storage and snapshot/restore authorities, hashed from stable
   inventory IDs in the **same namespace for both roles**. Never derive
   uniqueness from a path, filesystem name, random label or certificate alone.

```json
{"protocol":"guarded-custody/v1","role":"owner","challenge":"<hex>","domain":"<hex>","policy":"<hex>","state_authority":"<hex>","restore_authority":"<hex>","role_leaf":"<hex>","sole_native_writer":true}
```

4. Sign exact bytes on each custodian (for example `openssl pkeyutl -sign
   -rawin -inkey role-signing.key -in record.json -out record.sig`). Transfer
   only public keys, records and signatures to the verifier.
5. Run `capacity-guarded-custody -challenge HEX -domain HEX -policy HEX` with
   five options per role: `-{controller,owner}-record`, `-…-signature`,
   `-…-public-key`, `-…-signer-pin`, `-…-leaf`. All identifiers are nonzero
   lowercase SHA256 hex, except the random challenge which has the same format.
   Reject mixed challenges, role/certificate substitutions and overlapping
   authority IDs. A zero exit **only** verifies paired signed declarations.

Remaining installed evidence: positively verify disjoint backup/restore control
and key custody; inspect that the original owner is the only native writer;
prove predecessor shutdown/drain before any successor; qualify original native
operation/incarnation under loss and restart. Privileged host administration or
a copied identity invalidates the installation assumptions. The preflight cannot
detect an untruthful custodian, a hidden writer, or a joint rollback. Never use
it to release capacity, retry an unknown effect or activate a pool.
