//go:build linux

package dircustody

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"os"
	"strings"
	"testing"
)

func testHostGeneration(t *testing.T, root string) HostGenerationSpec {
	t.Helper()
	mkfs, sha := mkfsFixture(t, root)
	spec := makeAllocSpec(t, root, "native", mkfs, sha)
	h := func(s string) string { return strings.Repeat(s, 64) }
	files := map[string]string{"bin/Runner.Listener": h("3"), "bin/Runner.Listener.dll": h("4")}
	raw, _ := json.Marshal(files)
	policy := nativeapi.PolicySpec{Controller: spec.Controller, Host: spec.Host, DomainID: spec.DomainID, Version: nativeapi.GuardedDirPolicyVersion, ServerVersion: nativeapi.GuardedDirNativeVersion, NativeSHA256: h("c"), LauncherSHA256: h("d"), EgressDigest: h("e"),
		Pools: map[string]nativeapi.Pool{spec.GARMPoolID: {Flavor: "small", Image: "runner", Fingerprint: h("a"), Type: "container", Arch: "amd64", ExpectedProfiles: []string{"default"}, StoragePool: "pool", Bridge: "br0",
			ProtectedImage: &protectedboot.ImageDescriptor{InitSHA256: h("1"), LauncherSHA256: h("2"), BundleDigest: protectedboot.Hash(raw), RunnerRelease: protectedboot.PinnedRunnerRelease, UID: 1001, GID: 1001, Files: files}}}}
	pol, err := nativeapi.NewGuardedDirPolicy(policy)
	if err != nil {
		t.Fatal(err)
	}
	spec.PolicyDigest = pol.Digest()
	cert, key, err := nativeBirthKey("host")
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(cert)
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	spec.NativeServerKey = hex.EncodeToString(pin[:])
	return HostGenerationSpec{Storage: spec, Policy: policy, Epoch: 1, BaseCertificate: cert, BaseKey: key}
}

func TestNativeGenerationMaterialOriginalOnly(t *testing.T) {
	base := testHostGeneration(t, t.TempDir())
	spec := base.Storage
	h := func(s string) string { return strings.Repeat(s, 64) }
	open := func() *os.File {
		f, err := os.Open(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	firstDir := open()
	original, _, err := nativeBirthSpec(firstDir, base)
	if err != nil {
		t.Fatal(err)
	}
	if original.NativeServerKey != spec.NativeServerKey || original.DomainID != spec.DomainID {
		t.Fatal("lost commissioned base")
	}
	secondDir := open()
	next := base
	next.Epoch = 2
	next.PreviousSHA256 = h("b")
	next.Storage.AllocationID = h("c")
	a, m, err := nativeBirthSpec(secondDir, next)
	if err != nil {
		t.Fatal(err)
	}
	b, n, err := nativeBirthSpec(secondDir, next)
	if err != nil || a != b || !bytes.Equal(m.Key, n.Key) {
		t.Fatalf("original replay %v", err)
	}
	if a.NativeServerKey == original.NativeServerKey || a.OwnerIncarnation == original.OwnerIncarnation || a.DomainID == original.DomainID || a.PolicyDigest == original.PolicyDigest || a.OwnerScopeSHA256 == original.OwnerScopeSHA256 {
		t.Fatal("successor reused birth identity")
	}
	next.PreviousSHA256 = h("3")
	if _, _, err := nativeBirthSpec(secondDir, next); err == nil {
		t.Fatal("substituted predecessor accepted")
	}
	next.PreviousSHA256 = h("b")
	next.Storage.AllocationID = h("8")
	if _, _, err := nativeBirthSpec(secondDir, next); err == nil {
		t.Fatal("substituted request accepted")
	}
}
