//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func TestIncusSetupMonitorPreparedScopeRejectsAliases(t *testing.T) {
	scope := enrolledmonitoring.Tier2CommissioningScope{
		SetupTargetID: "prepared", ConnectorProfile: "approved", ConnectorProject: "only-this-project",
		SetupTargetSHA256: fmtMonitorDigest([]byte("setup")), SetupSSHHostSPKISHA256: fmtMonitorDigest([]byte("ssh")),
		InstanceID: "original", HostProvisionSHA256: fmtMonitorDigest([]byte("launch")),
		MachineIDSHA256: fmtMonitorDigest([]byte("machine")),
		Observer:        enrolledmonitoring.Observer{BootID: "b7db1f6a-77cd-4fa9-a601-fb783df97b01"},
	}
	baseline := incussetup.CleanBaseline{HostProvisionSHA256: scope.HostProvisionSHA256,
		MachineIDSHA256: scope.MachineIDSHA256, BootID: scope.Observer.BootID}
	match := func(b incussetup.CleanBaseline, instance, id, profile, project, pin, key string) bool {
		return matchesIncusSetupMonitorPrepared(scope, b, instance, id, profile, project, pin, key)
	}
	args := []string{scope.InstanceID, scope.SetupTargetID, scope.ConnectorProfile, scope.ConnectorProject,
		scope.SetupTargetSHA256, scope.SetupSSHHostSPKISHA256}
	if !match(baseline, args[0], args[1], args[2], args[3], args[4], args[5]) {
		t.Fatal("positive exact prepared identity refused")
	}
	for i := range args {
		drift := append([]string(nil), args...)
		drift[i] += "-alias"
		if match(baseline, drift[0], drift[1], drift[2], drift[3], drift[4], drift[5]) {
			t.Fatalf("prepared scope accepted a change to component %d", i)
		}
	}
	for _, alter := range []func(*incussetup.CleanBaseline){
		func(b *incussetup.CleanBaseline) { b.BootID = "boot-after-restart" },
		func(b *incussetup.CleanBaseline) { b.MachineIDSHA256 = fmtMonitorDigest([]byte("other machine")) },
		func(b *incussetup.CleanBaseline) { b.HostProvisionSHA256 = fmtMonitorDigest([]byte("foreign launch")) },
	} {
		b := baseline
		alter(&b)
		if match(b, args[0], args[1], args[2], args[3], args[4], args[5]) {
			t.Fatal("prepared scope treated a physical drift as same instance")
		}
	}
}

func TestIncusSetupMonitorEnrollmentRequiresExactDisabledConnectedRoute(t *testing.T) {
	pin := func(v string) string { return fmtMonitorDigest([]byte(v)) }
	e := enrolledmonitoring.Enrollment{HostID: "host", ReviewID: "review", ReviewRevision: pin("review"),
		ConnectionID: "dynamic", ConnectionRevision: 2, OriginSHA256: pin("origin"), ScopeSHA256: pin("scope"),
		DaemonSPKISHA256: pin("daemon"), IncusClientSPKISHA256: pin("client")}
	s := enrolledmonitoring.Tier2CommissioningScope{ConnectedEnrollmentID: pin("enrolled"), ConnectorProject: "stock", Enrollment: e}
	row := admission.ConnectedHostEnrollment{ID: s.ConnectedEnrollmentID, HostID: e.HostID, ReviewID: e.ReviewID,
		ReviewRevision: e.ReviewRevision, ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision,
		OriginSHA256: e.OriginSHA256, ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256, StoragePool: "default"}
	const endpoint = "https://192.0.2.12:8443"
	connection := admission.Connection{ID: e.ConnectionID, Revision: e.ConnectionRevision, State: "approved", Endpoint: endpoint,
		Project: s.ConnectorProject, ServerKeySHA256: e.DaemonSPKISHA256}
	route := onboardingProfileConfiguration{Endpoint: endpoint, Project: s.ConnectorProject, StoragePool: row.StoragePool}
	check := func(row admission.ConnectedHostEnrollment, c admission.Connection, p onboardingProfileConfiguration, mode string) bool {
		return matchesIncusSetupMonitorEnrollment(s, row, c, p, mode, endpoint)
	}
	if !check(row, connection, route, "disabled") {
		t.Fatal("exact disabled enrollment and route refused")
	}
	for _, mode := range []string{"enabled", "draining", "probe", ""} {
		if check(row, connection, route, mode) {
			t.Fatalf("accepted host mode %q", mode)
		}
	}
	for _, alter := range []func(*admission.ConnectedHostEnrollment, *admission.Connection, *onboardingProfileConfiguration){
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			r.ID = pin("replacement")
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			r.ReviewRevision = pin("old")
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			r.ScopeSHA256 = pin("foreign route")
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			c.Revision++
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			c.State = "draft"
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			c.Endpoint = "https://192.0.2.13:8443"
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			p.Project = "other"
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			p.StoragePool = "other"
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			p.TrustFromSetup = "prepared"
		},
		func(r *admission.ConnectedHostEnrollment, c *admission.Connection, p *onboardingProfileConfiguration) {
			p.ServerKeySHA256 = pin("other daemon")
		},
	} {
		r, c, p := row, connection, route
		alter(&r, &c, &p)
		if check(r, c, p, "disabled") {
			t.Fatal("accepted a drifted current enrollment")
		}
	}
}

func syntheticMonitorCertificate(t *testing.T, keyByte byte, serial int64) *x509.Certificate {
	t.Helper()
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{keyByte}, ed25519.SeedSize))
	template := &x509.Certificate{SerialNumber: big.NewInt(serial), IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		NotBefore: time.Unix(1700000000, 0), NotAfter: time.Unix(1800000000, 0)}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestIncusSetupMonitorServerTrustRejectsAnyDedicatedClientCA(t *testing.T) {
	client := syntheticMonitorCertificate(t, 1, 1)
	server := syntheticMonitorCertificate(t, 2, 2)
	other := syntheticMonitorCertificate(t, 3, 3)
	alias := syntheticMonitorCertificate(t, 1, 4) // same client CA public key, distinct DER
	pin := fmtMonitorDigest(client.RawSubjectPublicKeyInfo)
	wrap := func(cert *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	}
	join := func(a, b *x509.Certificate) []byte { return append(wrap(a), wrap(b)...) }
	if !strictMonitorServerCAPEM(join(server, other), pin) {
		t.Fatal("two valid distinct server anchors refused")
	}
	for _, malformed := range [][]byte{
		join(server, client), join(client, server), join(server, alias), join(server, server),
		append([]byte("unparsed content\n"), wrap(server)...),
		append(wrap(server), []byte("-----BEGIN CERTIFICATE-----END CERTIFICATE-----")...),
	} {
		if strictMonitorServerCAPEM(malformed, pin) {
			t.Fatal("overlap, key alias, or non-certificate bytes entered server trust")
		}
	}
}

func TestIncusSetupMonitorIncusAnchorBindsActualLeafBytes(t *testing.T) {
	old := syntheticMonitorCertificate(t, 1, 1)
	replacement := syntheticMonitorCertificate(t, 1, 2)
	if !bytes.Equal(old.RawSubjectPublicKeyInfo, replacement.RawSubjectPublicKeyInfo) || bytes.Equal(old.Raw, replacement.Raw) {
		t.Fatal("fixture must preserve the public key while replacing certificate bytes")
	}
	state := func(leaf *x509.Certificate, chain ...*x509.Certificate) tls.ConnectionState {
		return tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: [][]*x509.Certificate{chain}}
	}
	if !exactMonitorIncusTLSAnchor(state(old, old), old.Raw) {
		t.Fatal("exact verified leaf refused")
	}
	for _, bad := range []tls.ConnectionState{state(replacement, replacement), state(replacement, old), state(old, replacement), state(old)} {
		if exactMonitorIncusTLSAnchor(bad, old.Raw) {
			t.Fatal("same-key replacement or unverified actual certificate accepted")
		}
	}
}

func TestIncusSetupMonitorObserverStatesAdoptionAndRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Second)
	store := managementStore(t)
	if err := store.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeTier2MonitorAdoptions(ctx); err != nil {
		t.Fatal(err)
	}

	pin := func(ch string) string { return strings.Repeat(ch, 64) }
	bootID := "704c99fe-b941-4ab5-8255-8563e6eac2d6"
	machineSHA := pin("a")
	collectorSHA := pin("b")

	// Seed an approved connection in SQLite.
	conn, err := store.PutConnection(ctx, admission.Connection{
		ID: "conn-mon", Endpoint: "https://10.40.0.5:8443", Project: "proj-mon",
		CredentialRef: "cred-mon", ServerKeySHA256: pin("1"),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = store.TransitionConnection(ctx, conn.ID, conn.Revision, "approved", conn.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	// Populate a minimal observer harness directly exercising all monitor states.
	scope := enrolledmonitoring.Tier2CommissioningScope{
		SetupTargetID:         "target-mon-1",
		MachineIDSHA256:       machineSHA,
		ConnectedEnrollmentID: pin("c"),
		Enrollment: enrolledmonitoring.Enrollment{
			HostID:                "host-mon-1",
			ReviewID:              "11111111-2222-4333-8444-555555555555",
			ReviewRevision:        pin("2"),
			ConnectionID:          conn.ID,
			ConnectionRevision:    conn.Revision,
			OriginSHA256:          pin("3"),
			ScopeSHA256:           pin("4"),
			DaemonSPKISHA256:      pin("1"),
			IncusClientSPKISHA256: pin("5"),
		},
		Observer: enrolledmonitoring.Observer{
			BootID:           bootID,
			Role:             enrolledmonitoring.PressureObserverRole,
			Mode:             enrolledmonitoring.PressureObserverMode,
			ServerSPKISHA256: pin("6"),
			ClientSPKISHA256: pin("7"),
		},
	}
	prepared := incusSetupMonitorPrepared{
		evidence: enrolledmonitoring.Tier2CommissioningEvidence{
			Scope:     scope,
			NotBefore: now.Add(-time.Minute),
			Expires:   now.Add(time.Hour),
		},
	}

	makeObserver := func(inv incussetup.Tier2MonitorInventory, invErr error, rosterAbsent bool, sampleAt time.Time, sampleErr error) *incusSetupMonitorObserver {
		o := &incusSetupMonitorObserver{
			commissioning: &incusSetupMonitorCommissioning{targetID: "target-mon-1"},
			cfg: incusSetupMonitorConfig{
				CollectorArtifactSHA256: collectorSHA,
				RosterAbsent:            rosterAbsent,
			},
			prepareFn: func(context.Context) (incusSetupMonitorPrepared, error) {
				return prepared, nil
			},
			inventoryFn: func(context.Context, incussetup.Tier2MonitorTarget) (incussetup.Tier2MonitorInventory, error) {
				return inv, invErr
			},
			pressureFn: func(_ context.Context, _ incusSetupMonitorPrepared, opt enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
				return opt.Observer, sampleAt, sampleErr
			},
		}
		return o
	}

	baseInv := incussetup.Tier2MonitorInventory{
		HostID:          scope.Enrollment.HostID,
		MachineIDSHA256: machineSHA,
		BootID:          bootID,
		Collector:       incussetup.Tier2PressureCollector,
		ArtifactSHA256:  collectorSHA,
		Activation:      incussetup.Tier2MonitorFixedSSH,
		ObservedAt:      time.Now(),
		Complete:        true,
		Installed:       true,
		ActivationKnown: true,
		Active:          true,
	}

	cases := []struct {
		name         string
		inv          incussetup.Tier2MonitorInventory
		invErr       error
		rosterAbsent bool
		sampleAt     time.Time
		sampleErr    error
		wantState    incussetup.Tier2MonitorState
	}{
		{
			name: "confirmed_absent",
			inv: incussetup.Tier2MonitorInventory{
				HostID: scope.Enrollment.HostID, MachineIDSHA256: machineSHA, BootID: bootID,
				Collector: incussetup.Tier2PressureCollector, Activation: incussetup.Tier2MonitorFixedSSH,
				ObservedAt: time.Now(), Complete: true, Installed: false,
			},
			wantState: incussetup.Tier2MonitorAbsent,
		},
		{
			name:         "installed_not_enrolled",
			inv:          baseInv,
			rosterAbsent: true,
			wantState:    incussetup.Tier2MonitorNotEnrolled,
		},
		{
			name: "installed_inactive",
			inv: func() incussetup.Tier2MonitorInventory {
				v := baseInv
				v.Active = false
				return v
			}(),
			wantState: incussetup.Tier2MonitorInactive,
		},
		{
			name:      "stale",
			inv:       baseInv,
			sampleAt:  time.Now().Add(-5 * time.Minute),
			wantState: incussetup.Tier2MonitorStale,
		},
		{
			name:      "healthy_ready",
			inv:       baseInv,
			sampleAt:  time.Now(),
			wantState: incussetup.Tier2MonitorReady,
		},
		{
			name: "mismatch_artifact",
			inv: func() incussetup.Tier2MonitorInventory {
				v := baseInv
				v.ArtifactSHA256 = pin("f")
				return v
			}(),
			sampleAt:  time.Now(),
			wantState: incussetup.Tier2MonitorMismatch,
		},
		{
			name: "mismatch_replaced_boot",
			inv: func() incussetup.Tier2MonitorInventory {
				v := baseInv
				v.BootID = "99999999-b941-4ab5-8255-8563e6eac2d6"
				return v
			}(),
			sampleAt:  time.Now(),
			wantState: incussetup.Tier2MonitorMismatch,
		},
		{
			name:      "unknown_probe_error",
			invErr:    enrolledmonitoring.ErrUnavailable,
			wantState: incussetup.Tier2MonitorUnknown,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			obs := makeObserver(tc.inv, tc.invErr, tc.rosterAbsent, tc.sampleAt, tc.sampleErr)
			got := obs.observe(ctx, "target-mon-1", incussetup.Target{}, incussetup.Report{})
			if got.State != tc.wantState {
				t.Fatalf("state=%q want=%q (%+v)", got.State, tc.wantState, got)
			}
		})
	}
}
