# Stock v0.2.2 cleanup/requeue probe

This bounded experiment runs the unmodified Linux AMD64 GARM release binary,
its SQLite store, its normal one-idle-runner pool and its external-provider
v0.1.1 child process interface. A loopback HTTP fixture stands in for GHES.
The provider is deliberately synthetic; it **never creates real infrastructure**.

Use Linux AMD64 and Python 3.11+ (including the system Python at
`/usr/bin/python3` for the external child). From the repo root, with a
disposable download directory:

```sh
work="$(mktemp -d)"
curl --fail --location --output "$work/release.tgz" \
  https://github.com/cloudbase/garm/releases/download/v0.2.2/garm-linux-amd64.tgz
(cd "$work" && echo '43daaa4f76af2749beaf962778b031ee5b68f773fdea8c4108548eac1ecd3538  release.tgz' | sha256sum -c - && tar xzf release.tgz garm)
python3 integration/stock-provider-retry/run.py "$work/garm"
```

The probe also refuses a mismatching binary digest before execution. It uses
throwaway credentials, a private temporary directory and loopback listeners;
it needs no Docker daemon, root privileges, GitHub access or Incus host to run.
Daemon, private DB, local test credentials, process traces and logs are removed
after the run. The supplied binary/downloads remain in the caller's directory.
Expect roughly 25–45 seconds on an idle host.

## What must happen

1. The first provider process records the exact GARM runner name and blocks
   before doing any infrastructure work. Stock kills the process at its
   configured two-second exec timeout and moves the instance to error.
2. Until the fixture reveals its own prior exact-name, never-created receipt,
   cleanup returns an error (exit 1). At least three cleanup attempts must
   occur with no second create and the runner still in error.
3. After the controlled reveal the next cleanup returns the provider ABI's
   NotFound (exit 30) **only for this known synthetic instance**. Stock then
   retries the very same name once and accepts the provider's running response.
   The test checks the event order and final stock API state. Intermediate
   `pending_create` may be too short-lived to observe on every run.

**Boundary:** this proves stock subprocess cancellation and retry semantics with
an ordinary pool. It does not establish that the controller plugin can safely
produce the equivalent receipt; that requires its own evidence. Neither a real
workflow, a real runner registration, two competing repositories, Incus, nor
a production write path are exercised. Do not turn ambiguous deletion into
success or enable a production adapter based on this result.

## Optional denial correlation check

Run the same fixture with `--denial-marker` to test an ordinary nonzero
provider exit instead of a timeout:

```sh
python3 integration/stock-provider-retry/run.py "$work/garm" --denial-marker
```

The provider emits two distinct opaque synthetic markers, one per stream.
The first (immediate) Delete cannot read them. Later scheduled Deletes read
the same authenticated instance endpoint and see both complete tokens in the
base64-encoded `provider_fault` while the instance is in error. The fault
clears when the instance leaves error in this fixture. A missing marker is
not a negative proof: stock instance updates can also clear the fault.
This test passes a throwaway local
admin session only to the synthetic fixture so it can observe the API at
the time of the Delete; it does not recommend sharing admin credentials with
a real provider. Provider stdout and stderr can appear in stock diagnostic
logs; never put a secret in a marker. This is a correlation transport, and
provider output by itself is never proof of no dispatch or deletion authority.

Run `python3 integration/stock-provider-retry/run.py "$work/garm" --plugin-denial-marker` to verify the exact plugin diagnostic format, including stderr newline and the exit-code suffix, against the stock binary.

See [native pre-dispatch recovery](../../docs/stock-native-predispatch-retry.md) for the implemented offline gateway fence, operation ordering, tests and limits. The synthetic process fixture above is a separate proof.
