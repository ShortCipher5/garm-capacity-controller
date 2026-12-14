//go:build linux

package dirintake

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

type prospectiveNoNetwork struct{ t *testing.T }

func (p prospectiveNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	p.t.Fatal("unbound client attempted a network request")
	return nil, ErrContinuityBroken
}

func TestProspectiveContinuityRequiresExactGenerationPin(t *testing.T) {
	guardian, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	public := hex.EncodeToString(guardian)
	transport := &AuthorityClient{http: &http.Client{Transport: prospectiveNoNetwork{t}}, prospectiveGuardian: public}
	c := &ContinuityClient{transport: transport, pin: ContinuityPin{PublicKeyHex: public}}
	ctx := context.Background()
	if _, err := transport.VerifyClosed(ctx, admission.GuardedDirDrainTarget{}, ""); !errors.Is(err, ErrIntakeAuthorityUnavailable) {
		t.Fatalf("unbound intake: %v", err)
	}
	if _, err := transport.ReadCommission(ctx, CommissionRequest{}); !errors.Is(err, ErrIntakeAuthorityUnavailable) {
		t.Fatalf("unbound commission: %v", err)
	}
	if _, err := c.Read(ctx, ContinuityRequest{}); !errors.Is(err, ErrContinuityBroken) {
		t.Fatalf("unbound continuity read: %v", err)
	}
	if err := c.VerifyStart(ctx, ContinuityBinding{}, &ContinuityEnvelope{}); !errors.Is(err, ErrContinuityBroken) {
		t.Fatalf("unbound verify: %v", err)
	}
	exact := ContinuityPin{PublicKeyHex: public, LeaseID: strings.Repeat("1", 64), EnforcementSHA256: strings.Repeat("2", 64)}
	wrong := exact
	wrong.PublicKeyHex = hex.EncodeToString(other)
	partial := exact
	partial.EnforcementSHA256 = ""
	for _, pin := range []ContinuityPin{wrong, partial} {
		if _, err := transport.ForContinuity(pin); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("intake accepted a wrong or partial pin: %v", err)
		}
		if _, err := c.ForPin(pin); !errors.Is(err, ErrContinuityBroken) {
			t.Fatalf("continuity accepted a wrong or partial pin: %v", err)
		}
	}
	boundIntake, err := transport.ForContinuity(exact)
	if err != nil || boundIntake.prospectiveGuardian != "" || len(boundIntake.continuity) != 1 || boundIntake.continuity[0] != exact || boundIntake.http != transport.http {
		t.Fatalf("intake did not bind exact pin: %v", err)
	}
	bound, err := c.ForPin(exact)
	if err != nil || bound.pin != exact || bound.transport != transport || c.pin.Valid() || transport.prospectiveGuardian != public {
		t.Fatalf("continuity did not bind exact pin without mutating template: %v", err)
	}
}
