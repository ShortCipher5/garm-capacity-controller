//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

func TestReadNativeCreateCheckpointRefusesCopiedPartialAndUnsafeFiles(t *testing.T) {
	id := func(s string) string { return strings.Repeat(s, 64) }
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	open := func(owner string) *nativeCreateCheckpoint {
		t.Helper()
		c, err := openNativeCreateCheckpoint(dir, id("1"), id("2"), owner)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.close() })
		return c
	}
	c := open(id("3"))
	claim := admission.NativeOperationClaim{ID: id("4"), PermitID: "permit", EnvelopeDigest: id("5"),
		ParentClaimID: id("6"), RequestDigest: id("7"), Step: admission.NativeCreateStopped}
	r := nativeidentity.OperationRecord{StepClaimID: claim.ID, PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest,
		ParentClaimID: claim.ParentClaimID, Step: claim.Step, DomainID: id("1"), PolicyDigest: id("2"), NativeName: "runner-1",
		OperationID: "11111111-1111-4111-8111-111111111111", Outcome: "accepted"}
	if err := c.persist(claim, r); err != nil {
		t.Fatal(err)
	}
	reopened := open(id("3"))
	checkpoint, err := reopened.readNativeCreateCheckpoint(claim.ID)
	if err != nil || checkpoint.Record != r {
		t.Fatalf("canonical checkpoint unavailable: %v", err)
	}
	if got := reopened.diagnoseNativeCreateCheckpoint(context.Background(), nil, claim.ID, nativeidentity.Observation{}, nativeidentity.OperationObservation{}); got != checkpointUnresolved {
		t.Fatal("disk alone promoted to authority")
	}
	if _, err := open(id("8")).readNativeCreateCheckpoint(claim.ID); !errors.Is(err, ErrControl) {
		t.Fatal("wrong owner accepted")
	}
	p := filepath.Join(dir, claim.ID+".json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	other := id("8")
	if err := os.WriteFile(filepath.Join(dir, other+".json"), raw, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.readNativeCreateCheckpoint(other); !errors.Is(err, ErrControl) {
		t.Fatal("copied checkpoint accepted for another claim")
	}
	link := filepath.Join(dir, id("9")+".json")
	if err := os.Link(p, link); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.readNativeCreateCheckpoint(claim.ID); !errors.Is(err, ErrControl) {
		t.Fatal("hardlinked checkpoint accepted")
	}
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	for _, malformed := range [][]byte{raw[:len(raw)/2], append(append([]byte{}, raw...), '\n')} {
		if err := os.WriteFile(p, malformed, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := reopened.readNativeCreateCheckpoint(claim.ID); !errors.Is(err, ErrControl) {
			t.Fatal("noncanonical checkpoint accepted")
		}
	}
	if err := os.Rename(p, p+".data"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(p+".data", p); err != nil {
		t.Fatal(err)
	}
	if _, err := reopened.readNativeCreateCheckpoint(claim.ID); !errors.Is(err, ErrControl) {
		t.Fatal("symbolic link accepted")
	}
	if _, err := reopened.readNativeCreateCheckpoint(id("a")); !errors.Is(err, ErrControl) {
		t.Fatal("missing checkpoint accepted")
	}
}
