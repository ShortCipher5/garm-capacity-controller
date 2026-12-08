package observerview

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

type enrolledFixtureSampler func(context.Context) (enrolledmonitoring.Sample[sshinventory.Headroom], error)

func (s enrolledFixtureSampler) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[sshinventory.Headroom], error) {
	return s(ctx)
}

func enrolledOptions() enrolledmonitoring.OptIn {
	hash := func(s string) string { return strings.Repeat(s, 64) }
	return enrolledmonitoring.OptIn{
		Enabled: true,
		Enrollment: enrolledmonitoring.Enrollment{HostID: "reviewed", ReviewID: "review", ReviewRevision: hash("a"),
			ConnectionID: "connection", ConnectionRevision: 4, OriginSHA256: hash("b"), ScopeSHA256: hash("c"),
			DaemonSPKISHA256: hash("d"), IncusClientSPKISHA256: hash("e")},
		Observer: enrolledmonitoring.Observer{Role: "garm-inventory", Mode: "fixed-bound-headroom",
			ServerSPKISHA256: hash("f"), ClientSPKISHA256: hash("1"), BootID: "10293847-1234-5678-9abc-def012345678"},
	}
}

func TestEnrolledHeadroomViewHoldsExactSampleUntilRevocation(t *testing.T) {
	o := enrolledOptions()
	ePub, eKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	oPub, oKey, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := enrolledmonitoring.NewProjection(o, ePub, oPub)
	if err != nil {
		t.Fatal(err)
	}
	approve := func() time.Time {
		t.Helper()
		c, err := p.Begin()
		if err != nil {
			t.Fatal(err)
		}
		makeAttestation := func(role enrolledmonitoring.ReviewRole, key ed25519.PrivateKey) enrolledmonitoring.Attestation {
			message, err := enrolledmonitoring.AttestationMessage(role, c, c.Issued)
			if err != nil {
				t.Fatal(err)
			}
			return enrolledmonitoring.Attestation{Observed: c.Issued, Signature: ed25519.Sign(key, message)}
		}
		if err := p.Accept(c, makeAttestation(enrolledmonitoring.EnrollmentReviewer, eKey), makeAttestation(enrolledmonitoring.ObserverReviewer, oKey)); err != nil {
			t.Fatal(err)
		}
		return c.Issued
	}
	ctx := context.Background()
	calls := 0
	var old, replaceBoot, revokeInCall bool
	a := int64(40)
	source, err := NewEnrolledHeadroomSource(o, p, enrolledFixtureSampler(func(context.Context) (enrolledmonitoring.Sample[sshinventory.Headroom], error) {
		calls++
		at := time.Now()
		proof, observed := o.Observer, at
		if old {
			observed = observed.Add(-time.Second)
		}
		if replaceBoot {
			proof.BootID = "10293847-1234-5678-9abc-def012345679"
		}
		if revokeInCall {
			p.Withdraw()
		}
		return enrolledmonitoring.Sample[sshinventory.Headroom]{
			Observer: proof, ObservedAt: at, Value: sshinventory.Headroom{ObservedAt: observed, AvailableRAMMiB: &a},
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewHeadroomCache(map[string]HeadroomSource{"other": source}); err == nil {
		t.Fatal("accepted held source under a different host row")
	}
	c, err := NewHeadroomCache(map[string]HeadroomSource{"reviewed": source})
	if err != nil {
		t.Fatal(err)
	}
	c.poll(ctx)
	assertUnavailable := func() {
		t.Helper()
		row := c.snapshot(time.Now())[0]
		if row.Status != "unavailable" || row.Sample != nil || row.SampleExpiresAt != nil {
			t.Fatalf("unavailable data leaked: %+v", row)
		}
	}
	assertUnavailable()
	if calls != 0 {
		t.Fatal("sampling started without independent review")
	}
	first := approve()
	if _, err := source.ReadHeadroom(ctx); err == nil || calls != 0 {
		t.Fatal("consumer bypassed held lease")
	}
	c.poll(ctx)
	row := c.snapshot(time.Now())[0]
	if calls != 1 || row.Status != "partial" || row.Sample == nil || *row.Sample.AvailableRAMMiB != 40 ||
		row.SampleExpiresAt == nil || !row.SampleExpiresAt.Equal(first.Add(staleAfter)) {
		t.Fatalf("exact reviewed measurement unavailable or lease length lost: %+v calls=%d", row, calls)
	}
	*row.Sample.AvailableRAMMiB = 70
	if got := c.snapshot(time.Now())[0]; *got.Sample.AvailableRAMMiB != 40 {
		t.Fatal("snapshot aliased held cache data")
	}
	wire, err := json.Marshal(row)
	if err != nil || strings.Contains(string(wire), o.Observer.BootID) || strings.Contains(string(wire), o.Observer.ClientSPKISHA256) {
		t.Fatal("view leaked private binding")
	}
	if got := c.snapshot(*row.SampleExpiresAt)[0]; got.Status != "stale" || got.Sample != nil || got.SampleExpiresAt != nil {
		t.Fatalf("expired lease reached view: %+v", got)
	}
	p.Withdraw()
	assertUnavailable() // next authenticated view, no sampling pass needed
	if calls != 1 {
		t.Fatal("view trigger issued transport call")
	}
	approve()
	assertUnavailable() // a new grant cannot revive the old cached sample
	old = true
	c.poll(ctx)
	assertUnavailable()
	old, replaceBoot = false, true
	c.poll(ctx)
	assertUnavailable()
	replaceBoot, revokeInCall = false, true
	c.poll(ctx)
	assertUnavailable()
	if calls != 4 {
		t.Fatalf("expected four reviewed read attempts, got %d", calls)
	}
}
