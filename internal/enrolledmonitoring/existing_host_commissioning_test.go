package enrolledmonitoring

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func existingHostFixture() (ExistingHostCommissioningAuthorization, Tier2CommissioningTrust, ed25519.PrivateKey) {
	pin := func(key string) string { return commissioningHash([]byte(key)) }
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	boot := "b7db1f6a-77cd-4fa9-a601-fb783df97b01"
	a := ExistingHostCommissioningAuthorization{
		Version: 1, NotBeforeUnix: commissioningFixtureNow.Unix() - 60, ExpiresUnix: commissioningFixtureNow.Unix() + 300,
		ExistingHostCommissioningScope: ExistingHostCommissioningScope{
			PressureEnvelopeSHA256: pin("pressure"), RosterSHA256: pin("approved-roster"),
			ObserverConfigSHA256: pin("protected-config"), SiteEpoch: 4, SetupTargetID: "existing-7",
			SetupTargetSHA256: pin("existing-target-scope"), SetupSSHHostSPKISHA256: pin("existing-ssh"),
			MachineIDSHA256: pin("existing-machine"), BootID: boot, ConnectedEnrollmentID: pin("existing-enrollment"),
			ConnectorProfile: "existing-stock", ConnectorProject: "prj-existing",
			Enrollment: Enrollment{HostID: "existing-host", ReviewID: "existing-review",
				ReviewRevision: pin("review-revision"), ConnectionID: "existing-connection", ConnectionRevision: 3,
				OriginSHA256: pin("review-origin"), ScopeSHA256: pin("connection-scope"),
				DaemonSPKISHA256: pin("existing-incus-daemon"), IncusClientSPKISHA256: pin("existing-incus-client")},
			Observer: Observer{Role: PressureObserverRole, Mode: PressureObserverMode,
				ServerSPKISHA256: pin("observer-server"), ClientSPKISHA256: pin("observer-client"), BootID: boot},
			TimestampServerSPKISHA256: pin("timestamp-server"), TimestampClientSPKISHA256: pin("timestamp-client"),
			TimestampClientCASPKISHA256: pin("dedicated-timestamp-ca"),
		},
	}
	return a, Tier2CommissioningTrust{
		PressureEnvelopeSHA256: a.PressureEnvelopeSHA256, RosterSHA256: a.RosterSHA256,
		ObserverConfigSHA256: a.ObserverConfigSHA256, SiteEpoch: a.SiteEpoch, Publisher: key.Public().(ed25519.PublicKey),
	}, key
}

func signExistingHost(t *testing.T, a ExistingHostCommissioningAuthorization, key ed25519.PrivateKey, domain string) []byte {
	t.Helper()
	payload, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(ExistingHostCommissioningEnvelope{Authorization: a,
		Signature: ed25519.Sign(key, append([]byte(domain), payload...))})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestExistingHostCommissioningVerifiesDetachedScopeAndRejectsCrossDomainReplay(t *testing.T) {
	a, trust, key := existingHostFixture()
	raw := signExistingHost(t, a, key, ExistingHostCommissioningSignatureDomain)
	trust.ReceiptSHA256 = commissioningHash(raw)
	out, err := VerifyExistingHostCommissioning(raw, trust, commissioningFixtureNow)
	if err != nil || out.Scope != a.ExistingHostCommissioningScope || out.Expires.Unix() != a.ExpiresUnix {
		t.Fatalf("existing-host scope refused: %+v %v", out, err)
	}
	if _, err := VerifyTier2Commissioning(raw, trust, commissioningFixtureNow); err == nil {
		t.Fatal("existing-host receipt replayed as prepared-image commissioning")
	}
	preparedPayload, err := json.Marshal(Tier2CommissioningAuthorization{
		Version: 1, NotBeforeUnix: a.NotBeforeUnix, ExpiresUnix: a.ExpiresUnix,
		Tier2CommissioningScope: Tier2CommissioningScope{
			PressureEnvelopeSHA256: a.PressureEnvelopeSHA256, RosterSHA256: a.RosterSHA256,
			ObserverConfigSHA256: a.ObserverConfigSHA256, SiteEpoch: a.SiteEpoch, SetupTargetID: a.SetupTargetID,
			SetupTargetSHA256: a.SetupTargetSHA256, SetupSSHHostSPKISHA256: a.SetupSSHHostSPKISHA256,
			InstanceID: "prepared-vm", HostProvisionSHA256: commissioningHash([]byte("launch")), MachineIDSHA256: a.MachineIDSHA256,
			ConnectedEnrollmentID: a.ConnectedEnrollmentID, ConnectorProfile: a.ConnectorProfile, ConnectorProject: a.ConnectorProject,
			Enrollment: a.Enrollment, Observer: a.Observer, TimestampServerSPKISHA256: a.TimestampServerSPKISHA256,
			TimestampClientSPKISHA256: a.TimestampClientSPKISHA256, TimestampClientCASPKISHA256: a.TimestampClientCASPKISHA256,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	preparedRaw, err := json.Marshal(Tier2CommissioningEnvelope{Authorization: Tier2CommissioningAuthorization{
		Version: 1, NotBeforeUnix: a.NotBeforeUnix, ExpiresUnix: a.ExpiresUnix,
		Tier2CommissioningScope: Tier2CommissioningScope{
			PressureEnvelopeSHA256: a.PressureEnvelopeSHA256, RosterSHA256: a.RosterSHA256,
			ObserverConfigSHA256: a.ObserverConfigSHA256, SiteEpoch: a.SiteEpoch, SetupTargetID: a.SetupTargetID,
			SetupTargetSHA256: a.SetupTargetSHA256, SetupSSHHostSPKISHA256: a.SetupSSHHostSPKISHA256,
			InstanceID: "prepared-vm", HostProvisionSHA256: commissioningHash([]byte("launch")), MachineIDSHA256: a.MachineIDSHA256,
			ConnectedEnrollmentID: a.ConnectedEnrollmentID, ConnectorProfile: a.ConnectorProfile, ConnectorProject: a.ConnectorProject,
			Enrollment: a.Enrollment, Observer: a.Observer, TimestampServerSPKISHA256: a.TimestampServerSPKISHA256,
			TimestampClientSPKISHA256: a.TimestampClientSPKISHA256, TimestampClientCASPKISHA256: a.TimestampClientCASPKISHA256,
		},
	}, Signature: ed25519.Sign(key, append([]byte(Tier2CommissioningSignatureDomain), preparedPayload...))})
	if err != nil {
		t.Fatal(err)
	}
	preparedTrust := trust
	preparedTrust.ReceiptSHA256 = commissioningHash(preparedRaw)
	if _, err := VerifyTier2Commissioning(preparedRaw, preparedTrust, commissioningFixtureNow); err != nil {
		t.Fatalf("control prepared receipt refused: %v", err)
	}
	if _, err := VerifyExistingHostCommissioning(preparedRaw, preparedTrust, commissioningFixtureNow); err == nil {
		t.Fatal("prepared-image receipt replayed as existing-host commissioning")
	}
}

func TestExistingHostCommissioningRejectsDriftAmbiguityAndExpiry(t *testing.T) {
	a, trust, key := existingHostFixture()
	raw := signExistingHost(t, a, key, ExistingHostCommissioningSignatureDomain)
	check := func(raw []byte, now time.Time) {
		t.Helper()
		trust.ReceiptSHA256 = commissioningHash(raw)
		if got, err := VerifyExistingHostCommissioning(raw, trust, now); err != ErrUnavailable || got != (ExistingHostCommissioningEvidence{}) {
			t.Fatal("invalid existing-host evidence accepted")
		}
	}
	check(raw, time.Unix(a.ExpiresUnix, 0))
	check(raw, time.Unix(a.NotBeforeUnix-1, 0))
	for _, altered := range [][]byte{
		append(append([]byte(nil), raw...), '\n'),
		bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":1,"version":1`), 1),
		bytes.Replace(raw, []byte(`"boot_id":`), []byte(`"BOOT_ID":`), 1),
	} {
		check(altered, commissioningFixtureNow)
	}
	for _, alter := range []func(*ExistingHostCommissioningAuthorization){
		func(c *ExistingHostCommissioningAuthorization) {
			c.ExpiresUnix = c.NotBeforeUnix + tier2CommissioningMaxSeconds + 1
		},
		func(c *ExistingHostCommissioningAuthorization) { c.BootID = "c7db1f6a-77cd-4fa9-a601-fb783df97b01" },
		func(c *ExistingHostCommissioningAuthorization) { c.BootID = "00000000-0000-0000-0000-000000000000" },
		func(c *ExistingHostCommissioningAuthorization) { c.MachineIDSHA256 = strings.Repeat("0", 64) },
		func(c *ExistingHostCommissioningAuthorization) { c.Enrollment.ConnectionRevision = 0 },
		func(c *ExistingHostCommissioningAuthorization) {
			c.TimestampClientSPKISHA256 = c.Observer.ClientSPKISHA256
		},
	} {
		copy := a
		alter(&copy)
		check(signExistingHost(t, copy, key, ExistingHostCommissioningSignatureDomain), commissioningFixtureNow)
	}
	for _, change := range []func(*Tier2CommissioningTrust){
		func(c *Tier2CommissioningTrust) { c.SiteEpoch++ },
		func(c *Tier2CommissioningTrust) { c.RosterSHA256 = commissioningHash([]byte("other")) },
	} {
		copy := trust
		change(&copy)
		if _, err := VerifyExistingHostCommissioning(raw, copy, commissioningFixtureNow); err == nil {
			t.Fatal("trust drift accepted")
		}
	}
}
