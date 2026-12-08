package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func signingFixture(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func signReview(t *testing.T, role ReviewRole, key ed25519.PrivateKey, c Challenge, ts time.Time) Attestation {
	t.Helper()
	msg, err := AttestationMessage(role, c, ts)
	if err != nil {
		t.Fatal(err)
	}
	return Attestation{ts, ed25519.Sign(key, msg)}
}

func TestProjectionRejectsRoleAndKeyReuse(t *testing.T) {
	o, _, _ := bindingFixture(time.Now())
	p, _ := signingFixture(t)
	q, _ := signingFixture(t)
	if _, err := NewProjection(o, p, p); !errors.Is(err, ErrUnavailable) {
		t.Fatal("reviewer key reused across roles")
	}
	der, err := x509.MarshalPKIXPublicKey(q)
	if err != nil {
		t.Fatal(err)
	}
	dig := sha256.Sum256(der)
	o.Observer.ClientSPKISHA256 = hex.EncodeToString(dig[:])
	if _, err := NewProjection(o, p, q); !errors.Is(err, ErrUnavailable) {
		t.Fatal("observer signer reused as authority")
	}
}

func TestIndependentProjectionCohortReadRevocationAndReplay(t *testing.T) {
	ctx := context.Background()
	at := time.Now()
	o, _, observed := bindingFixture(at)
	ePub, ePriv := signingFixture(t)
	oPub, oPriv := signingFixture(t)
	p, err := NewProjection(o, ePub, oPub)
	if err != nil {
		t.Fatal(err)
	}
	p.clock = func() time.Time { return at }
	samples := 0
	g, err := New[int](o, p, sampleFunc(func(context.Context) (Sample[int], error) {
		samples++
		return observed, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	g.clock = func() time.Time { return at }
	expectHeld := func() {
		t.Helper()
		if _, err := g.Read(ctx); !errors.Is(err, ErrUnavailable) {
			t.Fatal("unreviewed source reached output")
		}
	}
	expectHeld()
	c, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	e := signReview(t, EnrollmentReviewer, ePriv, c, at)
	observer := signReview(t, ObserverReviewer, oPriv, c, at)
	if err := p.Accept(c, e, e); !errors.Is(err, ErrUnavailable) {
		t.Fatal("one issuer substituted for two")
	}
	wrongRole := signReview(t, EnrollmentReviewer, oPriv, c, at)
	if err := p.Accept(c, e, wrongRole); !errors.Is(err, ErrUnavailable) {
		t.Fatal("observer accepted in wrong role")
	}
	other := c
	other.Observer.BootID = "10293847-1234-5678-9abc-def012345679"
	wrongBoot := signReview(t, ObserverReviewer, oPriv, other, at)
	if err := p.Accept(c, e, wrongBoot); !errors.Is(err, ErrUnavailable) {
		t.Fatal("observer claim for other boot accepted")
	}
	expectHeld()
	if samples != 0 {
		t.Fatal("source contacted without independent authority")
	}
	if err := p.Accept(c, e, observer); err != nil {
		t.Fatal(err)
	}
	if read, err := g.Read(ctx); err != nil || read.Value != 23 || samples != 1 {
		t.Fatalf("exact current cohort failed: %v", err)
	}
	if _, err := p.Current(ctx, "different-host"); !errors.Is(err, ErrUnavailable) {
		t.Fatal("cross-host lease")
	}
	if err := p.Accept(c, e, observer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("consumed nonce accepted")
	}
	p.Withdraw()
	expectHeld()
	fresh, err := p.Begin()
	if err != nil || fresh.Nonce == c.Nonce || fresh.Generation <= c.Generation {
		t.Fatal("generation or nonce reused")
	}
	if err := p.Accept(fresh, e, observer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("old signatures replayed under new challenge")
	}
	at = at.Add(challengeWindow)
	lateE := signReview(t, EnrollmentReviewer, ePriv, fresh, fresh.Issued)
	lateO := signReview(t, ObserverReviewer, oPriv, fresh, fresh.Issued)
	if err := p.Accept(fresh, lateE, lateO); !errors.Is(err, ErrUnavailable) {
		t.Fatal("expired challenge accepted")
	}
	expectHeld()
}
