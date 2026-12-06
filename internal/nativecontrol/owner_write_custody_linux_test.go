//go:build linux

package nativecontrol

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestGuardedCreateSpendSurvivesRestoredClaimAndPermit(t *testing.T) {
	ctx := t.Context()
	digest := func(s string) string { return strings.Repeat(s, 64) }
	parent := admission.FreshNativeClaim{
		ClaimID: digest("1"), EnvelopeDigest: digest("2"),
		Envelope: admission.NativeExecutionEnvelope{
			PermitID: strings.Repeat("3", 32), RequestKey: digest("4"), BodyDigest: digest("5"),
		},
	}
	claim := admission.NativeOperationClaim{
		ID: digest("6"), Step: admission.NativeCreateStopped, PermitID: parent.Envelope.PermitID,
		EnvelopeDigest: parent.EnvelopeDigest, ParentClaimID: parent.ClaimID, RequestDigest: parent.Envelope.BodyDigest,
	}
	head := writeranchor.Head{Epoch: 1, CheckpointSHA256: digest("7")}
	spend, err := createAttemptSpend(parent, claim, digest("8"), head)
	if err != nil {
		t.Fatal(err)
	}
	private := filepath.Join(t.TempDir(), "custody")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(private, "attempts.db")
	binding := writeranchor.Binding{Authority: digest("a"), Scope: digest("b"), Lineage: digest("c")}
	if err := writeranchor.Initialize(ctx, path, binding, head); err != nil {
		t.Fatal(err)
	}
	store, err := writeranchor.Open(ctx, path, binding, true)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	next, err := store.SpendRetirement(ctx, binding, spend)
	if err != nil {
		t.Fatal(err)
	}
	// A database restored before dispatch can mint different canonical IDs
	// for the same exact stock request. The independent journal still refuses.
	parent.Envelope.PermitID = strings.Repeat("d", 32)
	parent.ClaimID, parent.EnvelopeDigest = digest("e"), digest("f")
	if _, err := createAttemptSpend(parent, claim, digest("8"), next); err == nil {
		t.Fatal("mismatched claim received a spend commitment")
	}
	claim.PermitID = parent.Envelope.PermitID
	claim.ID, claim.ParentClaimID, claim.EnvelopeDigest = digest("9"), parent.ClaimID, parent.EnvelopeDigest
	replay, err := createAttemptSpend(parent, claim, digest("9"), next)
	if err != nil || replay.Incarnation == spend.Incarnation || replay.Allocation != spend.Allocation {
		t.Fatalf("restored claim did not preserve the original request's uniqueness: %v", err)
	}
	if _, err := store.SpendRetirement(ctx, binding, replay); err == nil {
		t.Fatal("restored request earned a second physical CREATE")
	}
	for _, step := range []string{"bootstrap", admission.NativeStart, admission.NativeRetireStop} {
		mutation, err := existingWriteAttemptSpend(parent, step, claim.ID, claim.RequestDigest, digest("b"), digest("9"))
		if err != nil {
			t.Fatal(err)
		}
		mutation.ExpectedHead = next
		next, err = store.SpendRetirement(ctx, binding, mutation)
		if err != nil {
			t.Fatalf("first %s spend: %v", step, err)
		}
		replacement, err := existingWriteAttemptSpend(parent, step, digest("a"), claim.RequestDigest, digest("c"), digest("9"))
		if err != nil || replacement.Allocation != mutation.Allocation || replacement.Incarnation == mutation.Incarnation {
			t.Fatalf("%s lost original allocation or replacement identity: %v", step, err)
		}
		replacement.ExpectedHead = next
		if _, err := store.SpendRetirement(ctx, binding, replacement); err == nil {
			t.Fatalf("replacement earned a second %s", step)
		}
	}
	parent.Envelope.RequestKey = digest("0")
	sibling, err := createAttemptSpend(parent, claim, digest("9"), next)
	if err != nil || sibling.Allocation == spend.Allocation {
		t.Fatalf("different exact request did not get an independent key: %v", err)
	}
}
