//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"golang.org/x/crypto/ssh"
)

func existingHostSSHKey(t *testing.T) (ssh.Signer, string, string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	crypto, ok := signer.PublicKey().(ssh.CryptoPublicKey)
	if !ok {
		t.Fatal("not a crypto public key")
	}
	der, err := x509.MarshalPKIXPublicKey(crypto.CryptoPublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return signer, ssh.FingerprintSHA256(signer.PublicKey()), fmtMonitorDigest(der)
}

func TestExistingHostMonitorCommissioningPrepareAdoptAndRevoke(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("fixture uses root-controlled public commissioning records")
	}
	ctx := t.Context()
	now := time.Now().UTC().Truncate(time.Second)
	store := managementStore(t)
	if err := store.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.InitializeTier2MonitorAdoptions(ctx); err != nil {
		t.Fatal(err)
	}

	daemon := testsupport.NewFakeIncus(t, "existing-daemon")
	daemon.SetHostResources(8, 16<<30, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000<<20, 2000<<20)
	incusClient := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := incusClient.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := store.PutConnection(ctx, admission.Connection{
		ID: "existing-incus", CredentialRef: "existing-read", Endpoint: daemon.Server.URL,
		Project: "runners", ServerKeySHA256: identity.ServerKeyFingerprint(),
	}, 0)
	if err != nil {
		t.Fatal(err)
	}
	conn, err = store.TransitionConnection(ctx, conn.ID, conn.Revision, "approved", conn.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now().UTC()
	bracket, _, err := incusClient.BeginDiscoveryOrigin(ctx, "116a24d9-2c28-4efd-a1a1-d05065ec7dc6", conn.ID, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := incusClient.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snapshotJSON, _ := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	review, err := store.RecordConnectionDiscoveryReviewWithOrigin(ctx, "116a24d9-2c28-4efd-a1a1-d05065ec7dc6", conn.ID, start, snapshotJSON, nil, conn.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := incusClient.ObserveConnectedEnrollment(ctx, review.ID, review.Revision, review.Profile, conn.Revision)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := store.EnrollConnectedHostFromReview(ctx, "existing-host", admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}, "disabled", review, proof)
	if err != nil {
		t.Fatal(err)
	}

	hostSigner, adminFP, _ := existingHostSSHKey(t)
	_, _, sshHostSPKI := existingHostSSHKey(t)
	restrictedKey, _, _ := existingHostSSHKey(t)
	hostKey := string(ssh.MarshalAuthorizedKey(hostSigner.PublicKey()))
	daemonURL, err := url.Parse(daemon.Server.URL)
	if err != nil {
		t.Fatal(err)
	}
	listenAddr := daemonURL.Host
	_, portText, _ := net.SplitHostPort(listenAddr)
	portNum, _ := strconv.Atoi(portText)

	clientTLSFiles := daemon.ConnectedEnrollmentTLSFiles(t)
	clientCertRaw, err := os.ReadFile(clientTLSFiles.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	clientBlock, _ := pem.Decode(clientCertRaw)
	if clientBlock == nil {
		t.Fatal("missing client certificate PEM")
	}
	bootstrap := &incussetup.ConnectorBootstrap{
		Project: "runners", Listen: listenAddr,
		Fingerprint: fmtMonitorDigest(clientBlock.Bytes), PublicDER: base64.StdEncoding.EncodeToString(clientBlock.Bytes),
	}
	target := incussetup.Target{
		Address: "127.0.0.1", Port: uint16(portNum), User: "root",
		HostKey: hostKey, AdminFingerprint: adminFP, Bootstrap: bootstrap,
	}
	const targetID = "existing-target"
	scopeWire, err := json.Marshal([]any{"garm-tier2-held-monitor-setup-target/v1", targetID, "existing-profile",
		target.Address, target.Port, target.User, sshHostSPKI, target.AdminFingerprint, bootstrap.Project, bootstrap.Listen, bootstrap.Fingerprint})
	if err != nil {
		t.Fatal(err)
	}
	targetScope := fmtMonitorDigest(scopeWire)
	anchor := &setupAnchorSource{id: targetID, binding: fmtMonitorDigest([]byte("anchor")),
		profile: onboardingProfileConfiguration{Endpoint: "https://" + listenAddr, Project: "runners"}, store: store}

	// Constructor gate: RFC1918 targets require a clean baseline unless
	// allow_existing_host is explicitly enabled.
	privateTarget := target
	privateTarget.Address = "10.40.0.5"
	privateBootstrap := *bootstrap
	privateBootstrap.Listen = "10.40.0.5:8443"
	privateTarget.Bootstrap = &privateBootstrap
	privateAnchor := *anchor
	privateAnchor.profile.Endpoint = "https://10.40.0.5:8443"
	if _, ok := privateTarget.Tier2MonitorProbeHostSHA256(targetID, ssh.FingerprintSHA256(restrictedKey.PublicKey())); !ok {
		t.Fatal("restricted monitor probe host pin refused")
	}

	serverCA, clientCA := newGuardedGatewayTestCA(t), newGuardedGatewayTestCA(t)
	_, serverFiles := serverCA.mint(t, "timestamp-server", false)
	_, tsClientFiles := clientCA.mint(t, "timestamp-client", true)
	tsClientFiles.CA = serverCA.caPath
	serverPin, _ := observerDashboardTLSLocalPin(mustLoadTLS(t, serverFiles))
	clientPin, _ := observerDashboardTLSLocalPin(mustLoadTLS(t, tsClientFiles))

	// An isolated root-owned parent can replace /run in restricted test environments.
	// The production private-path checks still apply to every ancestor.
	parent := os.Getenv("GARM_TEST_PRIVATE_ROOT")
	if parent == "" {
		parent = "/run"
	}
	dir, err := os.MkdirTemp(parent, "garm-existing-monitor-test-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	writeFile := func(name string, data []byte) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, data, 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, 0444); err != nil {
			t.Fatal(err)
		}
		return p
	}
	pub, publisher, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publisherFile := writeFile("publisher.hex", []byte(hex.EncodeToString(pub)+"\n"))

	scope := enrolledmonitoring.ExistingHostCommissioningScope{
		PressureEnvelopeSHA256: fmtMonitorDigest([]byte("pressure")), RosterSHA256: fmtMonitorDigest([]byte("roster")),
		ObserverConfigSHA256: fmtMonitorDigest([]byte("observer-config")), SiteEpoch: 3,
		SetupTargetID: targetID, SetupTargetSHA256: targetScope, SetupSSHHostSPKISHA256: sshHostSPKI,
		MachineIDSHA256: fmtMonitorDigest([]byte("machine-id")), BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6",
		ConnectedEnrollmentID: enrolled.ID, ConnectorProfile: "existing-profile", ConnectorProject: "runners",
		Enrollment: enrolledmonitoring.Enrollment{
			HostID: enrolled.HostID, ReviewID: enrolled.ReviewID, ReviewRevision: enrolled.ReviewRevision,
			ConnectionID: enrolled.ConnectionID, ConnectionRevision: enrolled.ConnectionRevision,
			OriginSHA256: enrolled.OriginSHA256, ScopeSHA256: enrolled.ScopeSHA256,
			DaemonSPKISHA256:      enrolled.DaemonSPKISHA256,
			IncusClientSPKISHA256: fmtMonitorDigest(mustLeafSPKI(t, clientTLSFiles)),
		},
		Observer: enrolledmonitoring.Observer{
			Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
			ServerSPKISHA256: fmtMonitorDigest([]byte("observer-server")), ClientSPKISHA256: fmtMonitorDigest([]byte("observer-client")),
			BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6",
		},
		TimestampServerSPKISHA256: hex.EncodeToString(serverPin[:]), TimestampClientSPKISHA256: hex.EncodeToString(clientPin[:]),
		TimestampClientCASPKISHA256: fmtMonitorDigest(clientCA.caCert.RawSubjectPublicKeyInfo),
	}
	mintReceipt := func(s enrolledmonitoring.ExistingHostCommissioningScope) (string, string) {
		a := enrolledmonitoring.ExistingHostCommissioningAuthorization{
			Version: 1, NotBeforeUnix: now.Add(-time.Minute).Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
			ExistingHostCommissioningScope: s,
		}
		payload, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(enrolledmonitoring.ExistingHostCommissioningEnvelope{
			Authorization: a, Signature: ed25519.Sign(publisher, append([]byte(enrolledmonitoring.ExistingHostCommissioningSignatureDomain), payload...)),
		})
		if err != nil {
			t.Fatal(err)
		}
		return writeFile("existing-receipt.json", raw), fmtMonitorDigest(raw)
	}
	receiptFile, receiptSHA := mintReceipt(scope)
	files := incusSetupMonitorCommissioningFiles{
		ReceiptFile: receiptFile, PublisherFile: publisherFile, ReceiptSHA256: receiptSHA,
		PressureEnvelopeSHA256: scope.PressureEnvelopeSHA256, RosterSHA256: scope.RosterSHA256,
		ObserverConfigSHA256: scope.ObserverConfigSHA256, SiteEpoch: scope.SiteEpoch,
		TimestampClientCAFile: clientCA.caPath, TimestampTLS: tsClientFiles,
	}
	dynamic := map[string]onboardingProfileConfiguration{
		"existing-read": {Endpoint: daemon.Server.URL, Project: "runners", StoragePool: "runner-pool", TLS: clientTLSFiles},
	}
	if _, err := newIncusSetupMonitorCommissioning(files, incusSetupCleanBaselineSource{}, targetID, "existing-profile", privateTarget, &privateAnchor, store, dynamic, false); err == nil {
		t.Fatal("prepared-image mode accepted a missing clean baseline")
	}
	if _, err := newIncusSetupMonitorCommissioning(files, incusSetupCleanBaselineSource{}, targetID, "existing-profile", privateTarget, &privateAnchor, store, dynamic, true); err != nil {
		t.Fatalf("existing-host constructor refused without clean baseline: %v", err)
	}

	guard := &incusSetupMonitorCommissioning{
		files: files, allowExistingHost: true, targetID: targetID, profile: "existing-profile",
		targetScope: targetScope, sshHostSPKI: sshHostSPKI, target: target, anchor: anchor, store: store, dynamic: dynamic,
	}
	if _, err := guard.files.readExistingHostCurrent(now); err != nil {
		t.Fatalf("readExistingHostCurrent: %v", err)
	}
	if _, err := guard.current(ctx, now); err != nil {
		t.Fatalf("currentExistingHost: %v", err)
	}
	prepared, err := guard.prepare(ctx)
	if err != nil {
		t.Fatalf("live existing-host prepare against mTLS Incus failed: %v", err)
	}
	if prepared.existing.Scope != scope {
		t.Fatalf("prepared scope mismatch: %+v", prepared.existing.Scope)
	}

	collectorSHA := fmtMonitorDigest([]byte("collector"))
	obs := &incusSetupMonitorObserver{
		commissioning: guard,
		cfg:           incusSetupMonitorConfig{AllowExistingHost: true, CollectorArtifactSHA256: collectorSHA},
		prepareFn:     guard.prepare,
		inventoryFn: func(_ context.Context, tgt incussetup.Tier2MonitorTarget) (incussetup.Tier2MonitorInventory, error) {
			return incussetup.Tier2MonitorInventory{
				HostID: tgt.HostID, MachineIDSHA256: tgt.MachineIDSHA256, BootID: tgt.BootID,
				Collector: tgt.Collector, ArtifactSHA256: collectorSHA, Activation: incussetup.Tier2MonitorFixedSSH,
				ObservedAt: time.Now(), Complete: true, Installed: true, ActivationKnown: true, Active: true,
			}, nil
		},
		pressureFn: func(_ context.Context, _ incusSetupMonitorPrepared, opt enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
			return opt.Observer, time.Now(), nil
		},
	}
	got := obs.observe(ctx, targetID, target, incussetup.Report{})
	if got.State != incussetup.Tier2MonitorReady || !got.Adopted || got.Lineage != "existing_host" {
		t.Fatalf("existing-host adoption failed: %+v", got)
	}
	adopted, found, err := store.ActiveTier2MonitorAdoption(ctx, "existing-host")
	if err != nil || !found || adopted.ConnectedEnrollmentID != enrolled.ID || adopted.BootID != scope.BootID {
		t.Fatalf("durable adoption missing: %+v found=%v err=%v", adopted, found, err)
	}

	// Boot drift in the restricted inventory refuses adoption as mismatch.
	obs.inventoryFn = func(_ context.Context, tgt incussetup.Tier2MonitorTarget) (incussetup.Tier2MonitorInventory, error) {
		return incussetup.Tier2MonitorInventory{
			HostID: tgt.HostID, MachineIDSHA256: tgt.MachineIDSHA256, BootID: "99999999-b941-4ab5-8255-8563e6eac2d6",
			Collector: tgt.Collector, ArtifactSHA256: collectorSHA, Activation: incussetup.Tier2MonitorFixedSSH,
			ObservedAt: time.Now(), Complete: true, Installed: true, ActivationKnown: true, Active: true,
		}, nil
	}
	if drifted := obs.observe(ctx, targetID, target, incussetup.Report{}); drifted.State != incussetup.Tier2MonitorMismatch || drifted.Adopted {
		t.Fatalf("boot drift was not refused: %+v", drifted)
	}

	// Revoking the connected enrollment atomically revokes adoption and fails prepare closed.
	conn, err = store.Connection(ctx, conn.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.TransitionConnection(ctx, conn.ID, conn.Revision, "revoked", conn.ServerKeySHA256); err != nil {
		t.Fatal(err)
	}
	if _, err := guard.prepare(ctx); err == nil {
		t.Fatal("revoked enrollment still prepared")
	}
	if _, found, err := store.ActiveTier2MonitorAdoption(ctx, "existing-host"); err != nil || found {
		t.Fatalf("revocation left active monitor adoption: found=%v err=%v", found, err)
	}

	// Diagnostic inventory classification remains available from the signed
	// existing-host receipt even after enrollment is revoked, without adopting.
	obs.inventoryFn = func(_ context.Context, tgt incussetup.Tier2MonitorTarget) (incussetup.Tier2MonitorInventory, error) {
		return incussetup.Tier2MonitorInventory{
			HostID: tgt.HostID, MachineIDSHA256: tgt.MachineIDSHA256, BootID: tgt.BootID,
			Collector: tgt.Collector, Activation: incussetup.Tier2MonitorFixedSSH,
			ObservedAt: time.Now(), Complete: true, Installed: false,
		}, nil
	}
	diagnostic := obs.observe(ctx, targetID, target, incussetup.Report{})
	if diagnostic.State != incussetup.Tier2MonitorAbsent || diagnostic.Adopted || diagnostic.Lineage != "existing_host" {
		t.Fatalf("diagnostic classification after revocation failed: %+v", diagnostic)
	}
}

func TestExistingHostMonitorCheckIncusRefusesReplacedDaemon(t *testing.T) {
	ctx := t.Context()
	first := testsupport.NewFakeIncus(t, "first")
	second := testsupport.NewFakeIncus(t, "second")
	firstID, err := first.ConnectedEnrollmentObserver(t, "runner-pool").PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	secondID, err := second.ConnectedEnrollmentObserver(t, "runner-pool").PhysicalIdentity(ctx)
	if err != nil || secondID.ServerKeyFingerprint() == firstID.ServerKeyFingerprint() {
		t.Fatalf("replacement fixture must have a distinct daemon key: %v", err)
	}
	guard := &incusSetupMonitorCommissioning{allowExistingHost: true}
	prepared := incusSetupMonitorPrepared{
		existing: enrolledmonitoring.ExistingHostCommissioningEvidence{
			Scope: enrolledmonitoring.ExistingHostCommissioningScope{
				SetupTargetID: "existing-target",
				Enrollment: enrolledmonitoring.Enrollment{
					DaemonSPKISHA256: firstID.ServerKeyFingerprint(), OriginSHA256: firstID.OriginFingerprint(),
					ScopeSHA256: firstID.ScopeFingerprint(), IncusClientSPKISHA256: fmtMonitorDigest(mustLeafSPKI(t, first.ConnectedEnrollmentTLSFiles(t))),
				},
				Observer: enrolledmonitoring.Observer{BootID: "704c99fe-b941-4ab5-8255-8563e6eac2d6"},
			},
		},
		connection: admission.Connection{Endpoint: first.Server.URL, Project: "runners"},
		credential: onboardingProfileConfiguration{Endpoint: first.Server.URL, Project: "runners", TLS: first.ConnectedEnrollmentTLSFiles(t)},
	}
	if err := guard.checkIncus(ctx, prepared); err != nil {
		t.Fatalf("exact existing daemon refused: %v", err)
	}
	prepared.connection.Endpoint = second.Server.URL
	prepared.credential.Endpoint = second.Server.URL
	if err := guard.checkIncus(ctx, prepared); err == nil {
		t.Fatal("replaced Incus daemon accepted for existing-host commissioning")
	}
}

func mustLoadTLS(t *testing.T, files securefiles.TLSFiles) *tls.Config {
	t.Helper()
	cfg, err := securefiles.LoadTLS(files)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func mustLeafSPKI(t *testing.T, files securefiles.TLSFiles) []byte {
	t.Helper()
	raw, err := os.ReadFile(files.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	block, _ := pem.Decode(raw)
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert.RawSubjectPublicKeyInfo
}
