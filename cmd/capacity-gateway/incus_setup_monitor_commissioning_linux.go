//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/crypto/ssh"
)

type incusSetupMonitorCommissioningFiles struct {
	ReceiptFile            string               `json:"receipt_file"`
	PublisherFile          string               `json:"publisher_file"`
	ReceiptSHA256          string               `json:"receipt_sha256"`
	PressureEnvelopeSHA256 string               `json:"pressure_envelope_sha256"`
	RosterSHA256           string               `json:"roster_sha256"`
	ObserverConfigSHA256   string               `json:"observer_config_sha256"`
	SiteEpoch              uint64               `json:"site_epoch"`
	TimestampClientCAFile  string               `json:"timestamp_client_ca_file"`
	TimestampTLS           securefiles.TLSFiles `json:"timestamp_tls"`
}

type incusSetupMonitorCommissioning struct {
	files                                       incusSetupMonitorCommissioningFiles
	clean                                       incusSetupCleanBaselineSource
	targetID, profile, targetScope, sshHostSPKI string
	target                                      incussetup.Target
	anchor                                      *setupAnchorSource
	store                                       *admission.SQLiteStore
	dynamic                                     map[string]onboardingProfileConfiguration
}

type incusSetupMonitorPrepared struct {
	evidence     enrolledmonitoring.Tier2CommissioningEvidence
	clean        incussetup.CleanBaseline
	connection   admission.Connection
	credential   onboardingProfileConfiguration
	timestampTLS *tls.Config
}

// incusSetupMonitorTargetScope is a local canonical pin, not a substitute
// for the raw SSH key's DER SPKI or for a fresh exact connected enrollment.
func incusSetupMonitorTargetScope(id, profile string, target incussetup.Target) (string, string, error) {
	if !admission.ValidOnboardingProfileID(id) || !admission.ValidOnboardingProfileID(profile) ||
		!target.Valid() || target.Bootstrap == nil {
		return "", "", adminview.ErrConfiguration
	}
	rawSSH, err := hostbootstrap.PublicKey(target.HostKey)
	if err != nil || rawSSH.Type() != ssh.KeyAlgoED25519 {
		return "", "", adminview.ErrConfiguration
	}
	key, ok := rawSSH.(ssh.CryptoPublicKey)
	if !ok {
		return "", "", adminview.ErrConfiguration
	}
	der, err := x509.MarshalPKIXPublicKey(key.CryptoPublicKey())
	if err != nil {
		return "", "", adminview.ErrConfiguration
	}
	pin := fmtMonitorDigest(der)
	t := target.Bootstrap
	raw, err := json.Marshal([]any{"garm-tier2-held-monitor-setup-target/v1", id, profile, target.Address, target.Port,
		target.User, pin, target.AdminFingerprint, t.Project, t.Listen, t.Fingerprint})
	if err != nil {
		return "", "", adminview.ErrConfiguration
	}
	return fmtMonitorDigest(raw), pin, nil
}

func fmtMonitorDigest(raw []byte) string {
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func validMonitorCommissioningPath(path string) bool {
	return len(path) <= 4096 && path != "/" && filepath.IsAbs(path) && filepath.Clean(path) == path &&
		!strings.ContainsRune(path, 0)
}

func newIncusSetupMonitorCommissioning(files incusSetupMonitorCommissioningFiles, clean incusSetupCleanBaselineSource,
	id, profile string, target incussetup.Target, anchor *setupAnchorSource, db *admission.SQLiteStore,
	dynamic map[string]onboardingProfileConfiguration) (*incusSetupMonitorCommissioning, error) {
	scope, sshPin, err := incusSetupMonitorTargetScope(id, profile, target)
	if err != nil || !clean.configuredFor(id) || db == nil || anchor == nil || anchor.store != db || anchor.id != id ||
		len(dynamic) == 0 || target.Bootstrap == nil || anchor.profile.Project != target.Bootstrap.Project ||
		anchor.profile.Endpoint != "https://"+target.Bootstrap.Listen || files.SiteEpoch == 0 {
		return nil, adminview.ErrConfiguration
	}
	seen := map[string]bool{clean.File: true, clean.HostReceiptFile: true, anchor.profile.TLS.Certificate: true, anchor.profile.TLS.Key: true}
	for _, path := range []string{files.ReceiptFile, files.PublisherFile, files.TimestampClientCAFile, files.TimestampTLS.CA, files.TimestampTLS.Certificate, files.TimestampTLS.Key} {
		if !validMonitorCommissioningPath(path) || seen[path] {
			return nil, adminview.ErrConfiguration
		}
		seen[path] = true
	}
	for _, pin := range []string{files.ReceiptSHA256, files.PressureEnvelopeSHA256, files.RosterSHA256, files.ObserverConfigSHA256} {
		if !observerDashboardTLSPeerPin(pin) {
			return nil, adminview.ErrConfiguration
		}
	}
	targets := make(map[string]onboardingProfileConfiguration, len(dynamic))
	for alias, route := range dynamic {
		targets[alias] = route
	}
	// The original configuration pointer cannot retarget this prepared guard.
	frozen := *target.Bootstrap
	target.Bootstrap = &frozen
	frozenAnchor := *anchor
	return &incusSetupMonitorCommissioning{files: files, clean: clean, targetID: id, profile: profile,
		targetScope: scope, sshHostSPKI: sshPin, target: target, anchor: &frozenAnchor, store: db, dynamic: targets}, nil
}

func (f incusSetupMonitorCommissioningFiles) readCurrent(now time.Time) (enrolledmonitoring.Tier2CommissioningEvidence, error) {
	pub, err := securefiles.ReadRootPublicRecord(f.PublisherFile)
	if err != nil {
		return enrolledmonitoring.Tier2CommissioningEvidence{}, adminview.ErrConfiguration
	}
	text := strings.TrimSuffix(string(pub), "\n")
	key, err := hex.DecodeString(text)
	if err != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(key) != text {
		return enrolledmonitoring.Tier2CommissioningEvidence{}, adminview.ErrConfiguration
	}
	raw, err := securefiles.ReadRootPublicRecord(f.ReceiptFile)
	if err != nil {
		return enrolledmonitoring.Tier2CommissioningEvidence{}, adminview.ErrConfiguration
	}
	return enrolledmonitoring.VerifyTier2Commissioning(raw, enrolledmonitoring.Tier2CommissioningTrust{
		ReceiptSHA256: f.ReceiptSHA256, PressureEnvelopeSHA256: f.PressureEnvelopeSHA256,
		RosterSHA256: f.RosterSHA256, ObserverConfigSHA256: f.ObserverConfigSHA256,
		SiteEpoch: f.SiteEpoch, Publisher: ed25519.PublicKey(key),
	}, now)
}

func matchesIncusSetupMonitorPrepared(s enrolledmonitoring.Tier2CommissioningScope, baseline incussetup.CleanBaseline,
	instance, id, profile, project, targetScope, sshHost string) bool {
	return id == s.SetupTargetID && profile == s.ConnectorProfile && project == s.ConnectorProject &&
		instance == s.InstanceID && targetScope == s.SetupTargetSHA256 && sshHost == s.SetupSSHHostSPKISHA256 &&
		baseline.HostProvisionSHA256 == s.HostProvisionSHA256 && baseline.MachineIDSHA256 == s.MachineIDSHA256 &&
		baseline.BootID == s.Observer.BootID
}

func matchesIncusSetupMonitorEnrollment(s enrolledmonitoring.Tier2CommissioningScope, enrolled admission.ConnectedHostEnrollment,
	connection admission.Connection, route onboardingProfileConfiguration, mode, endpoint string) bool {
	want := s.Enrollment
	return mode == "disabled" && enrolled.ID == s.ConnectedEnrollmentID && enrolled.HostID == want.HostID &&
		enrolled.ReviewID == want.ReviewID && enrolled.ReviewRevision == want.ReviewRevision &&
		enrolled.ConnectionID == want.ConnectionID && enrolled.ConnectionRevision == want.ConnectionRevision &&
		enrolled.OriginSHA256 == want.OriginSHA256 && enrolled.ScopeSHA256 == want.ScopeSHA256 &&
		enrolled.DaemonSPKISHA256 == want.DaemonSPKISHA256 && connection.State == "approved" &&
		connection.ID == want.ConnectionID && connection.Revision == want.ConnectionRevision &&
		connection.ServerKeySHA256 == want.DaemonSPKISHA256 && connection.Endpoint == endpoint &&
		connection.Project == s.ConnectorProject && route.Endpoint == endpoint && route.Project == s.ConnectorProject &&
		route.StoragePool != "" && route.StoragePool == enrolled.StoragePool && route.TrustFromSetup == "" &&
		route.VerifiedServerName == "" && (route.ServerKeySHA256 == "" || route.ServerKeySHA256 == want.DaemonSPKISHA256)
}

// strictMonitorServerCAPEM examines each exact protected certificate before
// passing the very same bytes to the existing secure TLS loader. A CertPool
// equality test cannot detect overlap when the server bundle has extra roots.
func strictMonitorServerCAPEM(raw []byte, dedicatedClientCA string) bool {
	const begin = "-----BEGIN CERTIFICATE-----"
	const end = "-----END CERTIFICATE-----"
	if len(raw) == 0 || len(raw) > 64<<10 || !observerDashboardTLSPeerPin(dedicatedClientCA) {
		return false
	}
	roots := 0
	seen := make(map[string]bool)
	rest := bytes.TrimSpace(raw)
	for len(rest) != 0 {
		if roots == 16 || !bytes.HasPrefix(rest, []byte(begin)) {
			return false
		}
		cut := bytes.Index(rest, []byte(end))
		if cut < len(begin) || bytes.Contains(rest[len(begin):cut], []byte("-----BEGIN")) {
			return false
		}
		cut += len(end)
		if cut < len(rest) && rest[cut] != '\n' && rest[cut] != '\r' {
			return false
		}
		block, residual := pem.Decode(rest[:cut])
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(residual) != 0 {
			return false
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !cert.IsCA || !cert.BasicConstraintsValid {
			return false
		}
		pin := fmtMonitorDigest(cert.RawSubjectPublicKeyInfo)
		if pin == dedicatedClientCA || seen[pin] {
			return false
		}
		seen[pin] = true
		roots++
		rest = bytes.TrimSpace(rest[cut:])
	}
	return roots != 0
}

func (f incusSetupMonitorCommissioningFiles) loadTimestampTLS(s enrolledmonitoring.Tier2CommissioningScope, now time.Time) (*tls.Config, error) {
	raw, err := securefiles.Read(f.TimestampClientCAFile, 64<<10)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	block, rest := pem.Decode(bytes.TrimSpace(raw))
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return nil, adminview.ErrConfiguration
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || fmtMonitorDigest(ca.RawSubjectPublicKeyInfo) != s.TimestampClientCASPKISHA256 {
		return nil, adminview.ErrConfiguration
	}
	// The client-issuing CA is not the listener's server trust root.
	serverPEM, err := securefiles.Read(f.TimestampTLS.CA, 64<<10)
	if err != nil || !strictMonitorServerCAPEM(serverPEM, s.TimestampClientCASPKISHA256) {
		return nil, adminview.ErrConfiguration
	}
	cfg, err := securefiles.LoadTLSWithRootPEM(f.TimestampTLS, serverPEM)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	pin, ok := observerDashboardTLSLocalPin(cfg)
	if !ok || hex.EncodeToString(pin[:]) != s.TimestampClientSPKISHA256 {
		return nil, adminview.ErrConfiguration
	}
	leaf, err := x509.ParseCertificate(cfg.Certificates[0].Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		return nil, adminview.ErrConfiguration
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	intermediates := x509.NewCertPool()
	for _, der := range cfg.Certificates[0].Certificate[1:] {
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, adminview.ErrConfiguration
		}
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, CurrentTime: now,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, adminview.ErrConfiguration
	}
	return cfg, nil
}

// current reads independently pinned files and durable authority, never a
// browser report, historical snapshot, display hint or pressure reply.
func (g *incusSetupMonitorCommissioning) current(ctx context.Context, now time.Time) (incusSetupMonitorPrepared, error) {
	var empty incusSetupMonitorPrepared
	if ctx == nil || ctx.Err() != nil {
		return empty, adminview.ErrConfiguration
	}
	evidence, err := g.files.readCurrent(now)
	if err != nil {
		return empty, adminview.ErrConfiguration
	}
	s := evidence.Scope
	baseline, err := g.clean.loadFor(now, g.targetID, g.target)
	if err != nil {
		return empty, adminview.ErrConfiguration
	}
	raw, err := securefiles.Read(g.clean.HostReceiptFile, 8192)
	var instance struct {
		ID string `json:"instance_id"`
	}
	if err != nil || fmtMonitorDigest(raw) != baseline.HostProvisionSHA256 || json.Unmarshal(raw, &instance) != nil ||
		!matchesIncusSetupMonitorPrepared(s, baseline, instance.ID, g.targetID, g.profile, g.target.Bootstrap.Project, g.targetScope, g.sshHostSPKI) {
		return empty, adminview.ErrConfiguration
	}
	enrolled, err := g.store.ActiveConnectedHostEnrollment(ctx, s.Enrollment.HostID)
	if err != nil {
		return empty, adminview.ErrConfiguration
	}
	connection, err := g.store.Connection(ctx, s.Enrollment.ConnectionID)
	if err != nil {
		return empty, adminview.ErrConfiguration
	}
	snapshot, err := g.store.ReadSnapshot(ctx)
	host, known := snapshot.Config.Hosts[s.Enrollment.HostID]
	configured, ok := g.dynamic[connection.CredentialRef]
	if err != nil || !known || !ok || !matchesIncusSetupMonitorEnrollment(s, enrolled, connection, configured, host.Mode, g.anchor.profile.Endpoint) {
		return empty, adminview.ErrConfiguration
	}
	tlsCredentials, err := g.files.loadTimestampTLS(s, now)
	if err != nil || ctx.Err() != nil {
		return empty, adminview.ErrConfiguration
	}
	configured.ServerKeySHA256 = s.Enrollment.DaemonSPKISHA256
	return incusSetupMonitorPrepared{evidence: evidence, clean: baseline, connection: connection,
		credential: configured, timestampTLS: tlsCredentials}, nil
}

func exactMonitorIncusTLSAnchor(state tls.ConnectionState, der []byte) bool {
	if len(der) == 0 || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil ||
		!bytes.Equal(state.PeerCertificates[0].Raw, der) {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) != 0 && chain[0] != nil && bytes.Equal(chain[0].Raw, der) {
			return true
		}
	}
	return false
}

// checkIncus is deliberately separate from any timestamp request. The
// configured Incus key must actually be selected by a TLS handshake on the
// exact protected dynamic connection, and the verified daemon must match the
// independently retained clean setup anchor and connected origin/project.
func (g *incusSetupMonitorCommissioning) checkIncus(ctx context.Context, before incusSetupMonitorPrepared) error {
	if ctx == nil || ctx.Err() != nil {
		return adminview.ErrConfiguration
	}
	s := before.evidence.Scope
	der, err := g.store.IncusSetupAnchor(ctx, g.anchor.id, g.anchor.binding)
	if err != nil || len(der) == 0 || len(der) > 8192 {
		return adminview.ErrConfiguration
	}
	anchor, err := x509.ParseCertificate(der)
	if err != nil || fmtMonitorDigest(anchor.RawSubjectPublicKeyInfo) != s.Enrollment.DaemonSPKISHA256 {
		return adminview.ErrConfiguration
	}
	tlsCredentials, err := onboardingTLS(before.credential)
	if err != nil {
		return adminview.ErrConfiguration
	}
	pin, ok := observerDashboardTLSLocalPin(tlsCredentials)
	if !ok || hex.EncodeToString(pin[:]) != s.Enrollment.IncusClientSPKISHA256 ||
		tlsCredentials.GetClientCertificate != nil || tlsCredentials.ClientSessionCache != nil {
		return adminview.ErrConfiguration
	}
	prior := tlsCredentials.VerifyConnection
	tlsCredentials.VerifyConnection = func(state tls.ConnectionState) error {
		if ctx.Err() != nil || !exactMonitorIncusTLSAnchor(state, der) {
			return adminview.ErrConfiguration
		}
		if prior != nil {
			return prior(state)
		}
		return nil
	}
	var selected atomic.Bool
	tlsCredentials.GetClientCertificate = func(request *tls.CertificateRequestInfo) (*tls.Certificate, error) {
		cert := &tlsCredentials.Certificates[0]
		if ctx.Err() != nil || request == nil || request.SupportsCertificate(cert) != nil {
			return nil, adminview.ErrConfiguration
		}
		selected.Store(true)
		return cert, nil
	}
	client, err := incusapi.NewObserver(before.connection.Endpoint, before.connection.Project, s.Enrollment.DaemonSPKISHA256, tlsCredentials)
	if err != nil {
		return adminview.ErrConfiguration
	}
	defer client.Close()
	identity, err := client.PhysicalIdentity(ctx)
	if err != nil || ctx.Err() != nil || !selected.Load() || !identity.Valid() ||
		identity.CertificateFingerprint() != fmtMonitorDigest(der) ||
		identity.ServerKeyFingerprint() != s.Enrollment.DaemonSPKISHA256 ||
		identity.OriginFingerprint() != s.Enrollment.OriginSHA256 || identity.ScopeFingerprint() != s.Enrollment.ScopeSHA256 {
		return adminview.ErrConfiguration
	}
	after, err := g.store.IncusSetupAnchor(ctx, g.anchor.id, g.anchor.binding)
	if err != nil || ctx.Err() != nil || !bytes.Equal(der, after) {
		return adminview.ErrConfiguration
	}
	return nil
}

// prepare qualifies current local commissioning plus the fixed live Incus
// read only. It does not reobserve host boot/monitor inventory itself, obtain
// a pressure receipt or authorize a UI claim. Composition must require the
// exact guarded SSH inspection (not arbitrary Report values) and the
// separately current signed observer authority before any timestamp read.
func (g *incusSetupMonitorCommissioning) prepare(ctx context.Context) (incusSetupMonitorPrepared, error) {
	if ctx == nil || ctx.Err() != nil {
		return incusSetupMonitorPrepared{}, adminview.ErrConfiguration
	}
	ctx, cancelBudget := context.WithTimeout(ctx, 10*time.Second)
	defer cancelBudget()
	before, err := g.current(ctx, time.Now())
	if err != nil {
		return incusSetupMonitorPrepared{}, err
	}
	deadline := before.evidence.Expires
	if before.clean.ExpiresAt.Before(deadline) {
		deadline = before.clean.ExpiresAt
	}
	scope, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	if err := g.checkIncus(scope, before); err != nil {
		return incusSetupMonitorPrepared{}, err
	}
	after, err := g.current(scope, time.Now())
	if err != nil || scope.Err() != nil || before.evidence != after.evidence ||
		before.clean != after.clean || before.connection != after.connection || before.credential != after.credential {
		return incusSetupMonitorPrepared{}, adminview.ErrConfiguration
	}
	return after, nil
}
