//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func metadataCallbackFixture(t *testing.T) (renewalConfig, admission.DIRRenewalPlan, []byte, []byte) {
	t.Helper()
	return metadataCallbackFixtureWithRenewal(t, false)
}

func metadataCallbackFixtureWithRenewal(t *testing.T, renew bool) (renewalConfig, admission.DIRRenewalPlan, []byte, []byte) {
	t.Helper()
	dir := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if e := os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	now := time.Now().UTC().Truncate(time.Second)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, caT, caT, pub, priv)
	if e != nil {
		t.Fatal(e)
	}
	ca, e := x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	lp, _, _ := ed25519.GenerateKey(rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "fixture edge"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if renew {
		lt.NotAfter = now.Add(time.Hour) // still valid, insufficient >24h floor
	}
	leafDER, e := x509.CreateCertificate(rand.Reader, lt, ca, lp, priv)
	if e != nil {
		t.Fatal(e)
	}
	leafPath := write("leaf.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}))
	caPath := write("ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	physicalDir := "/root/garm-fresh27-edge-runtime-b75c7933/"
	installedPath := leafPath
	if renew {
		lt.SerialNumber = big.NewInt(3)
		lt.NotBefore = now.Add(-time.Minute)
		lt.NotAfter = now.Add(60 * time.Hour)
		newDER, e := x509.CreateCertificate(rand.Reader, lt, ca, lp, priv)
		if e != nil {
			t.Fatal(e)
		}
		installedPath = write("renewed.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: newDER}))
	}
	pin, err := admission.InspectMetadataCallbackRenewal(admission.RenewalCertificate{Role: metadataCallbackRenewalRole, Previous: leafPath, PreviousCA: caPath, Installed: installedPath, InstalledCA: caPath}, now)
	if err != nil {
		t.Fatal(err)
	}
	a := admission.PostTerminalTrustPin{Role: "upstream-stock-ingress", Endpoint: "https://172.31.250.3:18443", PreviousConfigCertificatePath: physicalDir + "old-stock.crt", InstalledConfigCertificatePath: physicalDir + "new-stock.crt", Previous: bytesDigest([]byte("old")), Installed: bytesDigest([]byte("new")), PreviousIngressExpiresAt: now.Add(-time.Hour), IngressExpiresAt: now.Add(time.Hour), PublicCertificate: physicalDir + "public-edge.crt"}
	doc := map[string]any{"Controller": "fixture", "Upstream": a.Endpoint, "StockCertificate": a.PreviousConfigCertificatePath, "StockFingerprint": a.Previous, "ExpiresAt": a.PreviousIngressExpiresAt.Format(time.RFC3339), "PrivateCertificate": physicalDir + "private-edge.crt", "PrivateCA": physicalDir + "private-edge-ca.crt", "PublicCertificate": a.PublicCertificate}
	old, _ := json.Marshal(doc)
	doc["StockCertificate"] = a.InstalledConfigCertificatePath
	doc["StockFingerprint"] = a.Installed
	doc["ExpiresAt"] = a.IngressExpiresAt.Format(time.RFC3339)
	next, _ := json.Marshal(doc)
	a.PreviousConfigSHA256, a.InstalledConfigSHA256 = bytesDigest(old), bytesDigest(next)
	pair := roleFiles{Previous: write("old.json", old), Installed: write("next.json", next)}
	c := renewalConfig{PostTerminal: &admission.ProspectivePilotProof{}, PostTerminalHeldGateway: &heldGatewayConfig{}, PostTerminalPublicWebhook: &admission.PublicWebhookChainInput{SourceHost: "physical", SourceCertificatePath: a.PublicCertificate}, PostTerminalTrustAnchors: []admission.PostTerminalTrustAnchor{{Role: a.Role, PreviousConfig: pair.Previous, InstalledConfig: pair.Installed}},
		Files:        map[string]roleFiles{physicalIngressAlias: pair, admission.PublicWebhookRenewalRole: pair},
		Certificates: []admission.RenewalCertificate{{Role: metadataCallbackRenewalRole, Previous: leafPath, PreviousCA: caPath, Installed: installedPath, InstalledCA: caPath}},
		PostTerminalRoleSources: []admission.PostTerminalRoleSource{
			{Role: metadataCallbackRenewalRole, Kind: "leaf", Source: "physical", SnapshotAlias: physicalIngressAlias, ConfigField: "/PrivateCertificate", CertificatePath: physicalDir + "private-edge.crt", ConfigSHA256: a.PreviousConfigSHA256, PreviousDER: pin.Previous},
			{Role: metadataCallbackRenewalRole, Kind: "issuer", Source: "physical", SnapshotAlias: physicalIngressAlias, ConfigField: "/PrivateCA", CertificatePath: physicalDir + "private-edge-ca.crt", ConfigSHA256: a.PreviousConfigSHA256, PreviousDER: pin.PreviousCA},
		}}
	c.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(c.PostTerminalRoleSources)
	p := admission.DIRRenewalPlan{PostTerminal: c.PostTerminal, PostTerminalHeldGateway: &c.PostTerminalHeldGateway.Review, PostTerminalRoleSources: c.PostTerminalRoleSources, Pins: []admission.RenewalPin{pin}, PostTerminalTrustPins: []admission.PostTerminalTrustPin{a},
		PostTerminalPublicWebhookChain: &admission.PostTerminalPublicWebhookChain{SourceHost: "physical", SourceCertificatePath: a.PublicCertificate, PreviousConfigSHA256: a.PreviousConfigSHA256, InstalledConfigSHA256: a.InstalledConfigSHA256}}
	p.Original.Spec.ControllerID = "fixture"
	p.Next.ControllerID = "fixture"
	p.InstallationSHA = renewalHash(map[string][2]string{physicalIngressAlias: {a.PreviousConfigSHA256, a.InstalledConfigSHA256}, admission.PublicWebhookRenewalRole: {a.PreviousConfigSHA256, a.InstalledConfigSHA256}})
	return c, p, old, next
}

func TestPostTerminalRetainedMetadataCallbackSource(t *testing.T) {
	c, p, old, next := metadataCallbackFixture(t)
	if !c.hasRenewalRoleFiles(metadataCallbackRenewalRole) || !c.checkOmittedMetadataCallbackRole(old, next, p) || c.checkFiles(p, nil) != nil {
		t.Fatal("actual shared physical ingress role rejected")
	}
	for name, mutate := range map[string]func(*renewalConfig){
		"wrong-alias":    func(q *renewalConfig) { q.PostTerminalRoleSources[0].SnapshotAlias = "other" },
		"wrong-host":     func(q *renewalConfig) { q.PostTerminalRoleSources[0].Source = "host-b" },
		"wrong-role":     func(q *renewalConfig) { q.PostTerminalRoleSources[0].Role = "external-server/other" },
		"wrong-pointer":  func(q *renewalConfig) { q.PostTerminalRoleSources[0].ConfigField = "/PublicCertificate" },
		"wrong-path":     func(q *renewalConfig) { q.PostTerminalRoleSources[0].CertificatePath = "/tmp/private-edge.crt" },
		"wrong-old-der":  func(q *renewalConfig) { q.PostTerminalRoleSources[0].PreviousDER = bytesDigest([]byte("wrong")) },
		"wrong-issuer":   func(q *renewalConfig) { q.PostTerminalRoleSources[1].PreviousDER = bytesDigest([]byte("wrong")) },
		"wrong-hash":     func(q *renewalConfig) { q.PostTerminalRoleSources[0].ConfigSHA256 = bytesDigest([]byte("wrong")) },
		"missing-issuer": func(q *renewalConfig) { q.PostTerminalRoleSources = q.PostTerminalRoleSources[:1] },
		"duplicate": func(q *renewalConfig) {
			q.PostTerminalRoleSources = append(q.PostTerminalRoleSources, q.PostTerminalRoleSources[0])
		},
		"wrong-direct-alias": func(q *renewalConfig) {
			q.Files[metadataCallbackRenewalRole] = roleFiles{Previous: q.Files[physicalIngressAlias].Previous}
		},
		"missing-public": func(q *renewalConfig) { q.PostTerminalPublicWebhook = nil },
		"missing-anchor": func(q *renewalConfig) { q.PostTerminalTrustAnchors = nil },
		"unshared-public-pair": func(q *renewalConfig) {
			q.Files[admission.PublicWebhookRenewalRole] = roleFiles{Previous: q.Files[physicalIngressAlias].Previous}
		},
		"wrong-review": func(q *renewalConfig) { q.PostTerminalHeldGateway = nil },
		"not-retained": func(q *renewalConfig) { q.Certificates[0].Installed = q.Certificates[0].PreviousCA },
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			q.Certificates = append([]admission.RenewalCertificate(nil), c.Certificates...)
			q.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), c.PostTerminalRoleSources...)
			q.PostTerminalHeldGateway = &heldGatewayConfig{Review: c.PostTerminalHeldGateway.Review}
			q.Files = map[string]roleFiles{physicalIngressAlias: c.Files[physicalIngressAlias], admission.PublicWebhookRenewalRole: c.Files[admission.PublicWebhookRenewalRole]}
			mutate(&q)
			if q.PostTerminalHeldGateway != nil {
				q.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(q.PostTerminalRoleSources)
			}
			if q.hasRenewalRoleFiles(metadataCallbackRenewalRole) {
				t.Fatal("invalid metadata source accepted")
			}
		})
	}
	bad := p
	bad.Pins = append([]admission.RenewalPin(nil), p.Pins...)
	bad.Pins[0].Installed = bytesDigest([]byte("not retained"))
	if c.checkFiles(bad, nil) == nil {
		t.Fatal("native non-retained pin accepted")
	}
	bad = p
	chain := *p.PostTerminalPublicWebhookChain
	bad.PostTerminalPublicWebhookChain = &chain
	chain.SourceHost = "host-b"
	if c.checkFiles(bad, nil) == nil {
		t.Fatal("wrong typed public source accepted")
	}
	for _, field := range []string{"private-edge.crt", "private-edge-ca.crt", "public-edge.crt"} {
		altered := []byte(strings.Replace(string(next), field, "unrelated.crt", 1))
		if c.checkOmittedMetadataCallbackRole(old, altered, p) {
			t.Fatal("changed retained credential reference accepted", field)
		}
	}
	// Rehash a changed unrelated field into the typed native pin/public chain;
	// the existing specialized trust recipe must still reject it.
	altered := []byte(strings.Replace(string(next), `"Controller":"fixture"`, `"Controller":"wrong"`, 1))
	path := filepath.Join(t.TempDir(), "altered.json")
	if e := os.WriteFile(path, altered, 0600); e != nil {
		t.Fatal(e)
	}
	q := c
	pair := roleFiles{Previous: c.Files[physicalIngressAlias].Previous, Installed: path}
	q.Files = map[string]roleFiles{physicalIngressAlias: pair, admission.PublicWebhookRenewalRole: pair}
	q.PostTerminalTrustAnchors = append([]admission.PostTerminalTrustAnchor(nil), c.PostTerminalTrustAnchors...)
	q.PostTerminalTrustAnchors[0].InstalledConfig = path
	changed := p
	changed.PostTerminalTrustPins = append([]admission.PostTerminalTrustPin(nil), p.PostTerminalTrustPins...)
	changed.PostTerminalTrustPins[0].InstalledConfigSHA256 = bytesDigest(altered)
	changedChain := *p.PostTerminalPublicWebhookChain
	changedChain.InstalledConfigSHA256 = bytesDigest(altered)
	changed.PostTerminalPublicWebhookChain = &changedChain
	changed.InstallationSHA = renewalHash(map[string][2]string{physicalIngressAlias: {bytesDigest(old), bytesDigest(altered)}, admission.PublicWebhookRenewalRole: {bytesDigest(old), bytesDigest(altered)}})
	if !q.checkOmittedMetadataCallbackRole(old, altered, changed) || q.checkFiles(changed, nil) == nil {
		t.Fatal("typed trust recipe failed to independently reject changed controller")
	}
}

func TestPostTerminalMetadataCallbackSameIssuerRenewalBeforeExpiry(t *testing.T) {
	c, p, old, next := metadataCallbackFixtureWithRenewal(t, true)
	pin := p.Pins[0]
	if pin.Previous == pin.Installed || pin.PreviousCA != pin.InstalledCA || !c.hasRenewalRoleFiles(metadataCallbackRenewalRole) ||
		!c.checkOmittedMetadataCallbackRole(old, next, p) || c.checkFiles(p, nil) != nil {
		t.Fatal("legitimate still-valid same-key private callback renewal refused")
	}
	if evidence, e := p.MetadataCallbackSuccessor(); e != nil || evidence == nil || evidence.Pin != pin {
		t.Fatal("changed private callback missing exact physical source binding", e)
	}
	// A signed pin cannot stand in for altered public copies or different
	// path, issuer, leaf identity, or shared ingress recipe.
	for name, change := range map[string]func(*renewalConfig, *admission.DIRRenewalPlan){
		"staged old leaf": func(q *renewalConfig, _ *admission.DIRRenewalPlan) {
			q.Certificates[0].Installed = q.Certificates[0].Previous
		},
		"wrong issuer": func(q *renewalConfig, _ *admission.DIRRenewalPlan) {
			q.Certificates[0].InstalledCA = q.Certificates[0].Installed
		},
		"wrong signed leaf": func(_ *renewalConfig, q *admission.DIRRenewalPlan) {
			q.Pins[0].Installed = bytesDigest([]byte("other"))
		},
		"wrong signed issuer": func(_ *renewalConfig, q *admission.DIRRenewalPlan) {
			q.Pins[0].InstalledCA = bytesDigest([]byte("other"))
		},
		"wrong physical role": func(_ *renewalConfig, q *admission.DIRRenewalPlan) {
			q.PostTerminalRoleSources[0].ConfigField = "/PublicCertificate"
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			q.Certificates = append([]admission.RenewalCertificate{}, c.Certificates...)
			bad := p
			bad.Pins = append([]admission.RenewalPin{}, p.Pins...)
			bad.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource{}, p.PostTerminalRoleSources...)
			change(&q, &bad)
			if q.checkOmittedMetadataCallbackRole(old, next, bad) {
				t.Fatal("changed callback receipt/source accepted")
			}
		})
	}
}
