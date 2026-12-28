//go:build linux

package managedgarm

import (
	"encoding/json"
	"testing"
)

func TestRetainedIntentRequiresOriginalProviderStage(t *testing.T) {
	r, _ := initialProviderFixture(t)
	names := []string{"alpha", "beta"}
	sealed := map[string]sealedFileIdentity{}
	for _, file := range append(initialProviderTLSNames(names), ".", "garm.toml", "api-cert.pem", "api-key.pem", "provider-alpha.json", "provider-beta.json") {
		sealed[file] = sealedFileIdentity{Device: 7, Inode: uint64(1 + len(sealed))}
	}
	r.Stage = &initialProviderStageBinding{Names: names, Sealed: sealed}
	admin := r.Spec.AdminSecretDirectory
	raw, _ := json.Marshal(r)
	if _, err := retainedIntent(raw, admin, hashBytes(raw)); err != nil {
		t.Fatal(err)
	}
	if _, err := retainedIntent(raw, admin, hashBytes(nil)); err == nil {
		t.Fatal("substituted intent")
	}
	if _, err := retainedIntent(raw, admin+"-other", hashBytes(raw)); err == nil {
		t.Fatal("cross-control intent")
	}
	delete(sealed, "api-key.pem")
	raw, _ = json.Marshal(r)
	if _, err := retainedIntent(raw, admin, hashBytes(raw)); err == nil {
		t.Fatal("incomplete sealed set")
	}
}
