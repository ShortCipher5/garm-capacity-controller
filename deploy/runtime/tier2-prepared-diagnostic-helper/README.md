# Prepared configured diagnostic helper release 2 (offline only)

This directory reproduces the bytes of a **fixed, read-only** helper for an already reviewed, already configured, prepared Debian 13 amd64 Incus host using a stock `dir` root pool. It does not enable Add Server, change Incus, commission an endpoint, install packages, qualify a resource monitor, or establish a privileged login policy. The current gateway does not dispatch this artifact.

## Reproduce and verify

From this directory, with the reviewed checkout present:
```sh
python3 -I assemble.py render --bundle /tmp/new-prepared-diagnostic-bundle
python3 -I assemble.py verify --bundle /tmp/new-prepared-diagnostic-bundle
python3 -m unittest -v test_assemble.py
```
The destination must be new and is not an install directory. The assembler creates an owner-only staging directory with two owner-only, non-executable files, validates both, and never executes the generated helper. Verification rejects unexpected files, links, changed bytes, or altered staging permissions. Both input source files must match the exact Git blob ID and SHA-256 in the versioned manifest. The assembler selects explicit textual definitions only; it neither imports nor embeds the full onboarding recipe. Any change to the helper or canonical manifest fails closed until a new version is reviewed.

## Review properties

- `manifest-v2.json` binds the current recipe digest to the same reviewed read-only helper code and the fixed installation path. The original `manifest-v1.json` is retained as release history.
- The fixed entry is root-owned/root-group, mode `0500`, **not setuid**, with a `/usr/bin/python3 -IS` shebang. It refuses a different path, non-root entry, extra arguments, or a non-isolated interpreter, and clears ambient environment before importing nonessential runtime modules. It has no caller-selected script, module, command, path, or apply mode.
- There is one typed JSON request over stdin (16,384-byte maximum, no duplicate or extra fields, exact prepared recipe digest) under the pinned companion's monotonic 22-second budget. The helper retains only the bounded protected host, boot and package reads. The only child operations are the exact read-only `dpkg`/`dpkg-query` argv listed in the manifest. The packaged bridge executable is observed as metadata, never run. System utilities must remain protected Debian image dependencies; the manifest does not measure their installed binary bytes.
- The fixed local Incus Unix socket receives only the three listed inventory GETs. The separate private TLS listener is contacted only when it matches the protected local daemon configuration and expected leaf; the probe sends no application data or client credentials. The result is a point-in-time stock diagnostic, not physical storage proof or authority to initialize, enroll, or place runners.

No installation or privilege grant is included. Before use, independent review must establish protected artifact delivery, owner/mode and ancestors, verified boot and runtime package identity, a dedicated authenticated principal limited to this exact zero-argument executable, and a sanitized launcher environment **before** interpreter startup. The gateway must preserve its independent, current journal/scope/leaf checks and should not use a generic admin interpreter for this helper. A generated file, passing fixture or matching manifest does not itself satisfy those gates.
