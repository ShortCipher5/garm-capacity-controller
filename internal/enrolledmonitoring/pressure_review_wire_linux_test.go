package enrolledmonitoring

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

func pressureReviewReplyFixture(t *testing.T, role ReviewRole, key ed25519.PrivateKey, c Challenge, at time.Time) []byte {
	t.Helper()
	msg, err := PressureAttestationMessage(role, c, at)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string]string{
		"role": string(role), "nonce": hex.EncodeToString(c.Nonce[:]),
		"observed_at": at.UTC().Format(time.RFC3339Nano),
		"signature":   base64.StdEncoding.EncodeToString(ed25519.Sign(key, msg)),
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestPressureReviewWireRequiresBothIndependentExactReplies(t *testing.T) {
	at := time.Now().UTC()
	legacy, _, _ := bindingFixture(at)
	scope := legacy
	scope.Observer.Role, scope.Observer.Mode = PressureObserverRole, PressureObserverMode
	incusPub, incusPriv := signingFixture(t)
	observerPub, observerPriv := signingFixture(t)
	p, err := NewPressureProjection(scope, incusPub, observerPub)
	if err != nil {
		t.Fatal(err)
	}
	p.clock = func() time.Time { return at }
	c, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	incus := pressureReviewReplyFixture(t, EnrollmentReviewer, incusPriv, c, at)
	observer := pressureReviewReplyFixture(t, ObserverReviewer, observerPriv, c, at)
	wrongSigner := pressureReviewReplyFixture(t, ObserverReviewer, incusPriv, c, at)
	changed := c
	changed.Observer.BootID = "00112233-4455-6677-8899-aabbccddeeff"
	wrongBoot := pressureReviewReplyFixture(t, ObserverReviewer, observerPriv, changed, at)

	for _, other := range [][]byte{nil, incus, wrongSigner, wrongBoot} {
		if err := p.AcceptPressureReviewReplies(c, incus, other); !errors.Is(err, ErrUnavailable) {
			t.Fatal("missing, wrong or differently bound observer reply accepted")
		}
	}
	headroom, err := NewProjection(legacy, incusPub, observerPub)
	if err != nil {
		t.Fatal(err)
	}
	if err := headroom.AcceptPressureReviewReplies(c, incus, observer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("pressure wire was accepted by the legacy projection")
	}
	if _, err := p.Current(context.Background(), scope.Enrollment.HostID); !errors.Is(err, ErrUnavailable) {
		t.Fatal("partial replies minted authority")
	}
	if err := p.AcceptPressureReviewReplies(c, incus, observer); err != nil {
		t.Fatal(err)
	}
	if r, err := p.Current(context.Background(), scope.Enrollment.HostID); err != nil || r.Generation != c.Generation {
		t.Fatalf("exact current lease absent: %+v, %v", r, err)
	}
	if err := p.AcceptPressureReviewReplies(c, incus, observer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("consumed pair replayed")
	}
	next, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.AcceptPressureReviewReplies(next, incus, observer); !errors.Is(err, ErrUnavailable) {
		t.Fatal("stale pair accepted for another nonce")
	}
}

func TestPressureReviewWireRefusesAliasesDuplicatesAndTrailing(t *testing.T) {
	at := time.Now().UTC()
	scope, _, _ := bindingFixture(at)
	scope.Observer.Role, scope.Observer.Mode = PressureObserverRole, PressureObserverMode
	ep, ek := signingFixture(t)
	op, _ := signingFixture(t)
	p, err := NewPressureProjection(scope, ep, op)
	if err != nil {
		t.Fatal(err)
	}
	p.clock = func() time.Time { return at }
	c, err := p.Begin()
	if err != nil {
		t.Fatal(err)
	}
	reply := string(pressureReviewReplyFixture(t, EnrollmentReviewer, ek, c, at))
	nonce := hex.EncodeToString(c.Nonce[:])
	if a, ok := decodePressureReviewReply([]byte(reply), EnrollmentReviewer, nonce); !ok || !a.Observed.Equal(at) {
		t.Fatalf("valid decoder result unavailable: %+v", a)
	}
	cases := []string{
		"", reply + " {}", strings.Repeat(" ", MaxPressureReviewReplyBytes) + reply,
		strings.Replace(reply, `"role":`, `"Role":`, 1),
		strings.Replace(reply, `"role":`, `"role":"incus-current-enrollment","role":`, 1),
		strings.Replace(reply, `"role":`, `"\u0072ole":`, 1),
		strings.Replace(reply, `"role":`, `"pub_key":"not-authority","role":`, 1),
		strings.Replace(reply, at.Format(time.RFC3339Nano), strings.TrimSuffix(at.Format(time.RFC3339Nano), "Z")+"+00:00", 1),
		strings.Replace(reply, nonce, strings.Repeat("f", 64), 1),
		strings.Replace(reply, `"incus-current-enrollment"`, "null", 1),
		strings.Replace(reply, `"signature":"`, `"signature":"!`, 1),
	}
	for _, candidate := range cases {
		if a, ok := decodePressureReviewReply([]byte(candidate), EnrollmentReviewer, nonce); ok || a.Signature != nil {
			t.Fatalf("invalid decoder result: %+v", a)
		}
	}
}
