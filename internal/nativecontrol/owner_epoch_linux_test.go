//go:build linux

package nativecontrol

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"
)

func testOwnerEpochScope() ownerEpochScope {
	return ownerEpochScope{
		domain: strings.Repeat("1", 64), policy: strings.Repeat("2", 64),
		serverLeaf: strings.Repeat("3", 64), claimLeaf: strings.Repeat("4", 64),
		serverSPKI: strings.Repeat("8", 64), claimSPKI: strings.Repeat("9", 64),
		controllerClientLeaf: strings.Repeat("5", 64), controllerServerLeaf: strings.Repeat("6", 64),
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
		"birth":           func(s *ownerEpochScope) { s.domain = strings.Repeat("7", 64) },
		"policy":          func(s *ownerEpochScope) { s.policy = strings.Repeat("7", 64) },
		"server":          func(s *ownerEpochScope) { s.serverLeaf = strings.Repeat("7", 64) },
		"claim":           func(s *ownerEpochScope) { s.claimLeaf = strings.Repeat("7", 64) },
		"control-client":  func(s *ownerEpochScope) { s.controllerClientLeaf = strings.Repeat("7", 64) },
		"control-server":  func(s *ownerEpochScope) { s.controllerServerLeaf = strings.Repeat("7", 64) },
		"owner-role-swap": func(s *ownerEpochScope) { s.serverLeaf, s.claimLeaf = s.claimLeaf, s.serverLeaf },
		"control-role-swap": func(s *ownerEpochScope) {
			s.controllerClientLeaf, s.controllerServerLeaf = s.controllerServerLeaf, s.controllerClientLeaf
		},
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
	noBirth := scope
	noBirth.domain = strings.Repeat("0", 64)
	noController := scope
	noController.controllerClientLeaf = ""
	for _, invalid := range []ownerEpochScope{{}, noBirth, noController} {
		if epoch, err := newOwnerEpoch(invalid); epoch != (ownerEpoch{}) || !errors.Is(err, ErrControl) {
			t.Fatal("missing or ambiguous scope emitted process commitment", err)
		}
	}
	for later := 1; later < 4; later++ {
		for earlier := 0; earlier < later; earlier++ {
			sameRole := scope
			roles := [...]*string{&sameRole.serverLeaf, &sameRole.claimLeaf, &sameRole.controllerClientLeaf, &sameRole.controllerServerLeaf}
			*roles[later] = *roles[earlier]
			if epoch, err := newOwnerEpoch(sameRole); epoch != (ownerEpoch{}) || !errors.Is(err, ErrControl) {
				t.Fatalf("reused exact leaf in roles %d and %d emitted commitment: %v", earlier, later, err)
			}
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

func ownerEpochTestRole(t *testing.T, key ed25519.PrivateKey, sn int64) *tls.Config {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(sn),
		NotBefore:    time.Unix(1000, 0),
		NotAfter:     time.Unix(2000, 0),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
}

func TestOwnerEpochRejectsReissuedSharedLocalKey(t *testing.T) {
	_, sharedKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_, separateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	server := ownerEpochTestRole(t, sharedKey, 1)
	reissued := ownerEpochTestRole(t, sharedKey, 2)
	claim := ownerEpochTestRole(t, separateKey, 3)
	scope := testOwnerEpochScope()
	scope.serverLeaf = fingerprint(server)
	scope.claimLeaf = fingerprint(reissued)
	if scope.serverLeaf == scope.claimLeaf ||
		ownerEpochLeafKey(server) == "" || ownerEpochLeafKey(server) != ownerEpochLeafKey(reissued) {
		t.Fatal("test needs different leaf certificates with one public key")
	}
	// The constructor receives only an optional value: a shared key with
	// distinct DER leaves withholds private custody, not a legacy startup error.
	legacy := &executionOwner{epoch: optionalLocalOwnerEpoch(scope, server, reissued)}
	if legacy.epoch != (ownerEpoch{}) {
		t.Fatal("reissued leaf sharing the owner-serving key minted an epoch")
	}

	scope.claimLeaf = fingerprint(claim)
	epoch := optionalLocalOwnerEpoch(scope, server, claim)
	if !epoch.scope.matchesLocalRoles(server, claim) {
		t.Fatal("distinct valid local roles did not bind")
	}
	// Even a separately qualified current scope cannot promote the existing
	// owner whose one-time construction withheld an epoch.
	if legacy.epoch.matches(epoch.scope, epoch.incarnation, [32]byte{1}) {
		t.Fatal("later qualification supplied a missing original owner epoch")
	}
	if epoch.scope.matchesLocalRoles(reissued, claim) || epoch.scope.matchesLocalRoles(server, reissued) {
		t.Fatal("role leaf drift accepted after binding")
	}
	wrongSPKI := epoch.scope
	wrongSPKI.claimSPKI = strings.Repeat("a", 64)
	if !wrongSPKI.valid() || wrongSPKI.matchesLocalRoles(server, claim) {
		t.Fatal("matching DER leaf pins bypassed the live key comparison")
	}
}
