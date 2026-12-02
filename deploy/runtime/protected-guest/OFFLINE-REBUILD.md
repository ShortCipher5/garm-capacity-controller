# Rebuild ed7 protected init from reviewed offline inputs

Scope: source ed7b68741a96de0e2e3e670f39b760a4c168d359, command
github.com/ShortCipher5/garm-capacity-controller/cmd/capacity-protected-boot,
Linux amd64 GOAMD64=v1. This reproduces a compile-only ELF, not an installed
guest, trusted runner bundle, signature, or boot qualification.

## Input and reference pins

Accept inputs only from an independent trusted review channel. Refuse an absent
or mismatched pin; do not infer trust by hashing the staged material itself.

| Bytes | SHA-256 |
| --- | --- |
| source-manifest (ten Git blob IDs and repo-relative paths) | 983f45d6c64672366d3a1d82c82b877b566ff820537afa6b41a302e6eaff0ef1 |
| go1.26.10.linux-amd64.tar.gz (official published archive checksum) | ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5 |
| golang.org/x/sys/@v/v0.42.0.zip (reviewed offline cache object) | 99df0ad90183debc80aee0b7489648574c6baa0c1cf5da37aaf591cf2e2d426a |
| golang.org/x/sys/@v/v0.42.0.info | 4f952cb1f57499e8605892ce833af159f1edd800d2ad09a25463674aa636756e |
| golang.org/x/sys/@v/v0.42.0.mod | 57f4393ea18d5446a12363b35c23a616d843fa1669c7121a70a2bc3a9677d665 |
| independently observed output ELF | 20695593579e39cbcd4fc9257132141649a911b170296a0a99360a0310aa203b |

Check module's zip and mod Go hashes against exact source go.sum:
h1:omrd2nAlyT5ESRdCLYdm3+fMfNFE/+Rf4bDIQImRJeo= and
h1:4GL1E5IUh+htKOUEOaiffhrAeqysfVGipDYzABqnCmw= respectively. No other
nonstandard module is in the observed binary; do not let Go resolve a missing
input online. Official archive checksum is not a detached signature.

## Procedure

1. Working in a fresh private temp directory on Linux amd64, verify all input
   SHA-256 pins before parsing. Source must be ten exact regular files only;
   reject unsafe paths (absolute, dot components, symlink ancestors), extra
   files, alternate source, and duplicate paths. For each approved row,
   compare the blob ID using `git hash-object --no-filters -- "$file"` over
   each staged file. Git blob IDs are anchored by the independently approved
   manifest SHA-256 and exact source revision. Do not build an arbitrary tree
   claiming the same revision. Archive extraction must happen in a private
   empty directory after verifying archive checksum; refuse a preexisting
   extracted toolchain. Confirm `go version` identifies go1.26.10 linux/amd64.
2. For each build, use a different newly created source, HOME, GOCACHE and
   GOMODCACHE, with absolute paths. Populate only the approved modules from
   the local verified proxy-format directory described by the input table.
   With sanitized environment, seed each cache using
   `GOPROXY=file:///absolute/verified/proxy GOSUMDB=off … go mod download -json golang.org/x/sys@v0.42.0`;
   require returned Sum and GoModSum to match exact go.sum, reject any error,
   and do not copy a pre-extracted mutable module tree or cached ziphash. The
   proxy fallback list contains no network endpoint. Then switch GOPROXY off.
3. In each separate verified source directory run:
   
       env -i PATH=/usr/bin:/bin HOME="$home" GOENV=off GOWORK=off \
         GOTOOLCHAIN=local GOTELEMETRY=off GOPROXY=off GOSUMDB=off \
         GOOS=linux GOARCH=amd64 GOAMD64=v1 CGO_ENABLED=0 \
         GOCACHE="$cache" GOMODCACHE="$modules" "$go" build \
         -mod=readonly -trimpath -buildvcs=false -buildmode=exe \
         -ldflags=-buildid= -o "$output" ./cmd/capacity-protected-boot

4. Require cmp between the outputs and require reference SHA-256. Inspect, do
   not execute: `readelf -h` is ELF64, little-endian, EXEC, X86-64;
   `readelf -lW` has no INTERP and `readelf -dW` no dynamic section/NEEDED.
   `go version -m` must record go1.26.10, the exact command import path,
   pinned x/sys, trimpath, exe build mode and target settings. Recheck source
   manifest and pins if a race or mismatch occurs. Do not emit a success receipt.
5. Write a new, otherwise immutable local receipt only after that check,
   recording exact source revision, manifest digest, all tool archive/module
   byte digests, Go content sums, target and flags, both ELF SHA-256s,
   validated ELF metadata and `boot_qualified:false`,
   `vendor_signature_verified:false`, and `guest_archive:null`. The latter is
   intentional: no guest archive created by this procedure.
