package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/onboarding"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type setupAnchorSource struct {
	id, binding string
	profile     onboardingProfileConfiguration
	store       *admission.SQLiteStore
	authorize   func(context.Context) bool
}

func setupProfileAnchor(a *adminConfiguration, profileID string, p onboardingProfileConfiguration, store *admission.SQLiteStore) (*setupAnchorSource, error) {
	if a == nil || !a.EnableIncusSetup || a.IncusSetup == nil || p.TLS.CA != "" || p.ServerKeySHA256 != "" || !admission.ValidOnboardingProfileID(profileID) || !admission.ValidOnboardingProfileID(p.TrustFromSetup) {
		return nil, adminview.ErrConfiguration
	}
	t, ok := a.IncusSetup.Targets[p.TrustFromSetup]
	if !ok || !t.Target.Valid() || t.Profile != profileID || t.Bootstrap == nil || t.Bootstrap.Project != p.Project || "https://"+t.Bootstrap.Listen != p.Endpoint || t.Bootstrap.ClientCertificateFile != p.TLS.Certificate {
		return nil, adminview.ErrConfiguration
	}
	cert, e := securefiles.Read(p.TLS.Certificate, 16384)
	if e != nil {
		return nil, e
	}
	b, e := incussetup.NewConnectorBootstrap(p.Project, t.Bootstrap.Listen, cert)
	if e != nil {
		return nil, e
	}
	// Bind identity to private endpoint, SSH host key, project, static profile
	// and client leaf, not secret bytes, arbitrary operator payload or a DNS lookup.
	raw, e := json.Marshal([]any{"incus-setup-anchor/v1", p.TrustFromSetup, profileID, t.Target.Address, t.Target.Port, t.Target.HostKey, p.Endpoint, p.Project, p.VerifiedServerName, b.Fingerprint})
	if e != nil {
		return nil, e
	}
	src := &setupAnchorSource{id: p.TrustFromSetup, binding: fmt.Sprintf("%x", sha256.Sum256(raw)), profile: p, store: store}
	if t.CleanBaseline != nil {
		clean := *t.CleanBaseline
		target := t.Target
		target.Bootstrap = b
		targetID := p.TrustFromSetup
		src.authorize = func(ctx context.Context) bool {
			return clean.authorized(ctx, targetID, target)
		}
	}
	// Offline: validate the complete route policy and matching client key without
	// dialing. This temporary root is not retained or used by Open.
	leaf, _ := pem.Decode(cert)
	ic, e := src.client(leaf.Bytes)
	if e != nil {
		return nil, e
	}
	ic.Close()
	return src, nil
}
func (s *setupAnchorSource) client(der []byte) (*incusapi.Client, error) {
	cert, e := x509.ParseCertificate(der)
	if e != nil {
		return nil, adminview.ErrConfiguration
	}
	creds, e := securefiles.LoadTLSWithRootPEM(s.profile.TLS, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	if e != nil {
		return nil, e
	}
	creds.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || !bytes.Equal(state.PeerCertificates[0].Raw, cert.Raw) {
			return adminview.ErrConfiguration
		}
		return nil
	}
	return incusapi.NewObserverWithServerName(s.profile.Endpoint, s.profile.Project, fmt.Sprintf("%x", sha256.Sum256(cert.RawSubjectPublicKeyInfo)), s.profile.VerifiedServerName, creds)
}
func (s *setupAnchorSource) Open(ctx context.Context) (onboarding.Observer, func(), error) {
	if s.store == nil || (s.authorize != nil && !s.authorize(ctx)) {
		return nil, nil, adminview.ErrConfiguration
	}
	der, e := s.store.IncusSetupAnchor(ctx, s.id, s.binding)
	if e != nil || (s.authorize != nil && !s.authorize(ctx)) {
		return nil, nil, adminview.ErrConfiguration
	}
	c, e := s.client(der)
	if e != nil {
		return nil, nil, e
	}
	return c, c.Close, nil
}
func (s *setupAnchorSource) PhysicalIdentity(ctx context.Context) (incusapi.PhysicalServerIdentity, error) {
	c, close, e := s.Open(ctx)
	if e != nil {
		return incusapi.PhysicalServerIdentity{}, e
	}
	defer close()
	return c.PhysicalIdentity(ctx)
}
func (s *setupAnchorSource) enroll(ctx context.Context, digest string, report incussetup.Report) error {
	return s.enrollChecked(ctx, digest, report, nil)
}

func (s *setupAnchorSource) enrollGuarded(ctx context.Context, digest string, report incussetup.Report, authorized func(context.Context) bool) error {
	if authorized == nil {
		return adminview.ErrConfiguration
	}
	return s.enrollChecked(ctx, digest, report, authorized)
}

func (s *setupAnchorSource) enrollChecked(ctx context.Context, digest string, report incussetup.Report, authorized func(context.Context) bool) error {
	if authorized != nil && !authorized(ctx) {
		return adminview.ErrConfiguration
	}
	if s.store == nil || report.Outcome != "verified" || report.State != "configured" || len(report.DaemonLeaf) == 0 || fmt.Sprintf("%x", sha256.Sum256(report.DaemonLeaf)) != report.Certificate {
		return adminview.ErrConfiguration
	}
	c, e := s.client(report.DaemonLeaf)
	if e != nil {
		return e
	}
	defer c.Close()
	if authorized != nil && !authorized(ctx) {
		return adminview.ErrConfiguration
	}
	ident, e := c.PhysicalIdentity(ctx)
	if e != nil || !ident.Valid() || ident.CertificateFingerprint() != report.Certificate || ident.ServerVersion() != report.Version {
		return adminview.ErrConfiguration
	}
	if authorized != nil {
		return s.store.FinishIncusSetupAnchorGuarded(ctx, s.id, digest, s.binding, report.DaemonLeaf, authorized)
	}
	return s.store.FinishIncusSetupAnchor(ctx, s.id, digest, s.binding, report.DaemonLeaf)
}
