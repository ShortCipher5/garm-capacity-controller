//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"math/big"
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
