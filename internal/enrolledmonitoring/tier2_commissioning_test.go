package enrolledmonitoring

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var commissioningFixtureNow = time.Unix(1800000000, 0).UTC()

func commissioningHash(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func commissioningFixture() (Tier2CommissioningAuthorization, Tier2CommissioningTrust, ed25519.PrivateKey) {
	pin := func(key string) string { return commissioningHash([]byte(key)) }
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	a := Tier2CommissioningAuthorization{Version: 1, NotBeforeUnix: commissioningFixtureNow.Unix() - 60,
		ExpiresUnix: commissioningFixtureNow.Unix() + 300, Tier2CommissioningScope: Tier2CommissioningScope{
			PressureEnvelopeSHA256: pin("pressure"), RosterSHA256: pin("approved-roster"),
			ObserverConfigSHA256: pin("protected-config"), SiteEpoch: 4, SetupTargetID: "prepared-21",
			SetupTargetSHA256: pin("host-scope"), SetupSSHHostSPKISHA256: pin("prepared-ssh"),
			InstanceID: "original-uefi-instance", HostProvisionSHA256: pin("commissioned-boot"),
			MachineIDSHA256: pin("machine-id"), ConnectedEnrollmentID: pin("original-disabled-enrollment"),
			ConnectorProfile: "prepared-stock", ConnectorProject: "prj-stock",
			Enrollment: Enrollment{HostID: "physical-host", ReviewID: "disabled-review",
				ReviewRevision: pin("review-revision"), ConnectionID: "initial-connected", ConnectionRevision: 2,
				OriginSHA256: pin("review-origin"), ScopeSHA256: pin("connection-scope"),
				DaemonSPKISHA256: pin("restricted-incus-daemon"), IncusClientSPKISHA256: pin("restricted-incus-client")},
			Observer: Observer{Role: PressureObserverRole, Mode: PressureObserverMode,
				ServerSPKISHA256: pin("observer-ssh-server"), ClientSPKISHA256: pin("observer-ssh-client"),
				BootID: "b7db1f6a-77cd-4fa9-a601-fb783df97b01"},
			TimestampServerSPKISHA256: pin("timestamp-server"), TimestampClientSPKISHA256: pin("timestamp-client"),
			TimestampClientCASPKISHA256: pin("dedicated-timestamp-ca"),
		}}
	return a, Tier2CommissioningTrust{PressureEnvelopeSHA256: a.PressureEnvelopeSHA256, RosterSHA256: a.RosterSHA256,
		ObserverConfigSHA256: a.ObserverConfigSHA256, SiteEpoch: a.SiteEpoch, Publisher: key.Public().(ed25519.PublicKey)}, key
}

func commissioningSigned(t *testing.T, a Tier2CommissioningAuthorization, key ed25519.PrivateKey, domain string) []byte {
	t.Helper()
	payload, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Tier2CommissioningEnvelope{Authorization: a,
		Signature: ed25519.Sign(key, append([]byte(domain), payload...))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestTier2CommissioningReturnsDetachedExactPublicScope(t *testing.T) {
	a, trust, key := commissioningFixture()
	raw := commissioningSigned(t, a, key, Tier2CommissioningSignatureDomain)
	trust.ReceiptSHA256 = commissioningHash(raw)
	out, err := VerifyTier2Commissioning(raw, trust, commissioningFixtureNow)
	if err != nil || out.Scope != a.Tier2CommissioningScope || out.Expires.Unix() != a.ExpiresUnix ||
		out.NotBefore.Unix() != a.NotBeforeUnix {
		t.Fatalf("exact prepared scope unavailable: %+v %v", out, err)
	}
	raw[0] = 0
	trust.Publisher[0] ^= 0x40
	if out.Scope.SetupTargetID != "prepared-21" || out.Scope.Enrollment.ConnectionRevision != 2 ||
		out.Scope.Observer.BootID != "b7db1f6a-77cd-4fa9-a601-fb783df97b01" {
		t.Fatal("verified evidence still aliased the input")
	}
}

func TestTier2CommissioningRejectsTrustDriftAndDifferentSigner(t *testing.T) {
	a, trust, key := commissioningFixture()
	raw := commissioningSigned(t, a, key, Tier2CommissioningSignatureDomain)
	trust.ReceiptSHA256 = commissioningHash(raw)
	for _, change := range []func(*Tier2CommissioningTrust){
		func(c *Tier2CommissioningTrust) { c.ReceiptSHA256 = commissioningHash([]byte("old")) },
		func(c *Tier2CommissioningTrust) {
			c.PressureEnvelopeSHA256 = commissioningHash([]byte("other-envelope"))
		},
		func(c *Tier2CommissioningTrust) { c.RosterSHA256 = commissioningHash([]byte("other-roster")) },
		func(c *Tier2CommissioningTrust) { c.ObserverConfigSHA256 = commissioningHash([]byte("other-config")) },
		func(c *Tier2CommissioningTrust) { c.SiteEpoch++ },
		func(c *Tier2CommissioningTrust) {
			c.Publisher = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{6}, 32)).Public().(ed25519.PublicKey)
		},
	} {
		copy := trust
		change(&copy)
		if got, err := VerifyTier2Commissioning(raw, copy, commissioningFixtureNow); err != ErrUnavailable || got != (Tier2CommissioningEvidence{}) {
			t.Fatal("receipt survived independently selected trust change")
		}
	}
	for _, sample := range [][]byte{
		commissioningSigned(t, a, key, "other-domain\x00"),
		bytes.Replace(raw, []byte("prepared-21"), []byte("prepared-22"), 1),
	} {
		trust.ReceiptSHA256 = commissioningHash(sample)
		if _, err := VerifyTier2Commissioning(sample, trust, commissioningFixtureNow); err != ErrUnavailable {
			t.Fatal("repinning alone authorized a different signature or target")
		}
	}
}

func TestTier2CommissioningRejectsAmbiguityWindowAndCrossRoleCollision(t *testing.T) {
	a, trust, key := commissioningFixture()
	check := func(raw []byte, now time.Time) {
		t.Helper()
		trust.ReceiptSHA256 = commissioningHash(raw)
		if out, err := VerifyTier2Commissioning(raw, trust, now); err != ErrUnavailable || out != (Tier2CommissioningEvidence{}) {
			t.Fatal("ambiguous, expired, or colliding evidence escaped")
		}
	}
	raw := commissioningSigned(t, a, key, Tier2CommissioningSignatureDomain)
	check(raw, time.Unix(a.ExpiresUnix, 0))
	check(raw, time.Unix(a.NotBeforeUnix-1, 999999999))
	for _, altered := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		append(append([]byte(nil), raw...), []byte("{}")...),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"setup_target_id":`), []byte(`"SETUP_TARGET_ID":`), 1),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"review_generation":1`), 1),
		bytes.Repeat([]byte{'x'}, tier2CommissioningMaxBytes+1),
	} {
		check(altered, commissioningFixtureNow)
	}
	pub, err := x509.MarshalPKIXPublicKey(trust.Publisher)
	if err != nil {
		t.Fatal(err)
	}
	for _, alter := range []func(*Tier2CommissioningAuthorization){
		func(c *Tier2CommissioningAuthorization) {
			c.ExpiresUnix = c.NotBeforeUnix + tier2CommissioningMaxSeconds + 1
		},
		func(c *Tier2CommissioningAuthorization) { c.Enrollment.ConnectionRevision = 0 },
		func(c *Tier2CommissioningAuthorization) { c.ConnectorProject = "" },
		func(c *Tier2CommissioningAuthorization) { c.InstanceID = "../looks-similar" },
		func(c *Tier2CommissioningAuthorization) { c.Observer.BootID = "00000000-0000-0000-0000-000000000000" },
		func(c *Tier2CommissioningAuthorization) { c.Observer.Mode = "not-the-pressure-mode" },
		func(c *Tier2CommissioningAuthorization) { c.MachineIDSHA256 = strings.Repeat("0", 64) },
		func(c *Tier2CommissioningAuthorization) { c.TimestampClientSPKISHA256 = c.Observer.ClientSPKISHA256 },
		func(c *Tier2CommissioningAuthorization) { c.TimestampServerSPKISHA256 = c.Enrollment.DaemonSPKISHA256 },
		func(c *Tier2CommissioningAuthorization) { c.TimestampClientCASPKISHA256 = c.TimestampServerSPKISHA256 },
		func(c *Tier2CommissioningAuthorization) { c.TimestampClientSPKISHA256 = commissioningHash(pub) },
		func(c *Tier2CommissioningAuthorization) { c.SetupSSHHostSPKISHA256 = c.TimestampClientSPKISHA256 },
	} {
		copy := a
		alter(&copy)
		check(commissioningSigned(t, copy, key, Tier2CommissioningSignatureDomain), commissioningFixtureNow)
	}
}
