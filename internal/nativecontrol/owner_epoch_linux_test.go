//go:build linux

package nativecontrol

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func testOwnerEpochScope() ownerEpochScope {
	return ownerEpochScope{
		domain: strings.Repeat("1", 64), policy: strings.Repeat("2", 64),
		serverLeaf: strings.Repeat("3", 64), claimLeaf: strings.Repeat("4", 64),
	}
}

func TestOwnerEpochRejectsOldIncarnationAndRoleDrift(t *testing.T) {
	scope := testOwnerEpochScope()
	old, err := newOwnerEpoch(scope)
	if err != nil {
		t.Fatal(err)
	}
	current, err := newOwnerEpoch(scope)
	if err != nil {
		t.Fatal(err)
	}
	challenge := [32]byte{1}
	if old.incarnation == current.incarnation || !old.matches(scope, old.incarnation, challenge) ||
		!current.matches(scope, current.incarnation, challenge) {
		t.Fatal("successive process commitments did not differ")
	}
	if current.matches(scope, old.incarnation, challenge) {
		t.Fatal("same daemon birth and roles accepted an old process commitment")
	}
	if current.matches(scope, current.incarnation, [32]byte{}) {
		t.Fatal("missing verifier challenge accepted")
	}
	for name, change := range map[string]func(*ownerEpochScope){
		"birth":  func(s *ownerEpochScope) { s.domain = strings.Repeat("5", 64) },
		"policy": func(s *ownerEpochScope) { s.policy = strings.Repeat("5", 64) },
		"server": func(s *ownerEpochScope) { s.serverLeaf = strings.Repeat("5", 64) },
		"claim":  func(s *ownerEpochScope) { s.claimLeaf = strings.Repeat("5", 64) },
		"roles":  func(s *ownerEpochScope) { s.serverLeaf, s.claimLeaf = s.claimLeaf, s.serverLeaf },
	} {
		t.Run(name, func(t *testing.T) {
			drift := scope
			change(&drift)
			if current.matches(drift, current.incarnation, challenge) {
				t.Fatal("different scope accepted")
			}
		})
	}
}

func TestOwnerEpochRequiresDistinctRolesAndLiveCustody(t *testing.T) {
	scope := testOwnerEpochScope()
	sameRole := scope
	sameRole.claimLeaf = sameRole.serverLeaf
	noBirth := scope
	noBirth.domain = strings.Repeat("0", 64)
	for _, invalid := range []ownerEpochScope{{}, sameRole, noBirth} {
		if epoch, err := newOwnerEpoch(invalid); epoch != (ownerEpoch{}) || !errors.Is(err, ErrControl) {
			t.Fatal("missing or ambiguous scope emitted process commitment", err)
		}
	}
	epoch, err := newOwnerEpoch(scope)
	if err != nil {
		t.Fatal(err)
	}
	// Even matching process metadata is not a substitute for the actual
	// retained native client, verified current boundary and enrolled claim role.
	owner := &executionOwner{epoch: epoch}
	if snapshot, err := owner.snapshotOwnerEpoch(context.Background(), scope, epoch.incarnation, [32]byte{1}); snapshot != (ownerEpochSnapshot{}) || !errors.Is(err, ErrControl) {
		t.Fatal("owner metadata alone emitted a snapshot", err)
	}
}
