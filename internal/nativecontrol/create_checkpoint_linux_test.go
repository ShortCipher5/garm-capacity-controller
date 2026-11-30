//go:build linux

package nativecontrol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestGuardedNativeCheckpointRetainsExactOriginalBinding(t *testing.T) {
	id := func(ch string) string { return strings.Repeat(ch, 64) }
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	open := func() *nativeCreateCheckpoint {
		t.Helper()
		c, err := openNativeCreateCheckpoint(dir, id("1"), id("2"), id("3"))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	c := open()
	claim := admission.NativeOperationClaim{ID: id("4"), PermitID: "permit", EnvelopeDigest: id("5"),
		ParentClaimID: id("6"), RequestDigest: id("7"), Step: admission.NativeCreateStopped}
	r := nativeidentity.OperationRecord{StepClaimID: claim.ID, PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest,
		ParentClaimID: claim.ParentClaimID, Step: claim.Step, DomainID: id("1"), PolicyDigest: id("2"), NativeName: "runner-1",
		OperationID: "11111111-1111-4111-8111-111111111111", Outcome: "accepted"}
	if err := c.capture(&ownerStep{claim: claim, accepted: r}, nativeapi.Operation{}); !errors.Is(err, ErrControl) {
		t.Fatal("zero opaque acknowledgement accepted")
	}
	wrongDomain := r
	wrongDomain.DomainID = id("0")
	if err := c.persist(claim, wrongDomain); !errors.Is(err, ErrControl) {
		t.Fatal("wrong domain accepted")
	}
	wrongClaim := claim
	wrongClaim.EnvelopeDigest = id("0")
	if err := c.persist(wrongClaim, r); !errors.Is(err, ErrControl) {
		t.Fatal("wrong envelope accepted")
	}
	if err := c.persist(claim, r); err != nil {
		t.Fatal(err)
	}
	if err := c.close(); err != nil {
		t.Fatal(err)
	}
	c = open()
	defer c.close()
	replacement := r
	replacement.OperationID = "22222222-2222-4222-8222-222222222222"
	if err := c.persist(claim, replacement); !errors.Is(err, ErrControl) {
		t.Fatal("duplicate/replacement acknowledgement overwritten after reopen")
	}
	raw, err := os.ReadFile(filepath.Join(dir, claim.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	var got nativeCreateReceipt
	if err := json.Unmarshal(raw, &got); err != nil || got.Record != r || got.OwnerLeaf != id("3") || got.RequestDigest != claim.RequestDigest {
		t.Fatalf("persisted receipt not exact: %v", err)
	}
}

func TestGuardedNativeCheckpointRefusesNonprivateDirectory(t *testing.T) {
	d := t.TempDir()
	if err := os.Chmod(d, 0755); err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	if c, err := openNativeCreateCheckpoint(d, hash, hash, hash); c != nil || !errors.Is(err, ErrControl) {
		t.Fatal("public directory accepted")
	}
}
