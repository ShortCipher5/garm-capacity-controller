//go:build linux

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestPostTerminalCentralHeldRoleFiles(t *testing.T) {
	root := t.TempDir()
	write := func(name string, raw []byte) string {
		t.Helper()
		p := filepath.Join(root, name)
		if e := os.WriteFile(p, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return p
	}
	encode := func(raw []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw}) }
	now := time.Now()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	caT := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caT, caT, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPath := write("ca.pem", encode(caDER))
	c := renewalConfig{PostTerminal: &admission.ProspectivePilotProof{}, PostTerminalHeldGateway: &heldGatewayConfig{}, Files: map[string]roleFiles{}}
	c.PostTerminalHeldGateway.Review.Host = "host-b"
	c.PostTerminalHeldGateway.Review.TLSReferences = []admission.HeldGatewayTLSReference{
		{Field: "/garm/tls/certificate", Role: "external-client/gateway-stock-reader", Kind: "leaf"},
		{Field: "/garm/tls/ca", Role: "external-client/gateway-stock-reader", Kind: "issuer"},
	}
	p := admission.DIRRenewalPlan{PostTerminal: c.PostTerminal, PostTerminalHeldGateway: &c.PostTerminalHeldGateway.Review}
	roles := map[string]any{}
	for i, role := range []string{"allocator", "operator", "external-client/gateway-stock-reader"} {
		lpub, _, _ := ed25519.GenerateKey(rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: role}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, ca, lpub, priv)
		if e != nil {
			t.Fatal(e)
		}
		old, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		oldPath := write(fmt.Sprintf("leaf-%d.pem", i), encode(der))
		pin := admission.RenewalPin{Role: role, Previous: bytesDigest(der), PreviousCA: bytesDigest(caDER), Installed: bytesDigest([]byte(role + "new")), InstalledCA: bytesDigest(caDER), LeafKey: bytesDigest(old.RawSubjectPublicKeyInfo)}
		p.Pins = append(p.Pins, pin)
		c.Certificates = append(c.Certificates, admission.RenewalCertificate{Role: role, Previous: oldPath, PreviousCA: caPath})
		base := centralHeldRecords[role]
		parts := strings.Split(base, "/")
		path := "/etc/garm-pilot-25290ba6/" + role + "/tls-pilot-25290ba6/" + parts[3]
		if role == "external-client/gateway-stock-reader" {
			path = "/etc/garm-gateway/tls-pilot-25290ba6/" + parts[3]
		}
		roles[parts[2]] = map[string]any{parts[3]: map[string]any{"leaf_sha256": pin.Previous, "spki_sha256": pin.LeafKey, "purpose": "sslclient", "tls": map[string]any{"certificate": path + ".pem", "ca": path + ".ca.pem", "key": path + ".key"}}}
		c.PostTerminalRoleSources = append(c.PostTerminalRoleSources,
			admission.PostTerminalRoleSource{Role: role, Kind: "leaf", Source: "host-b", SnapshotAlias: "central-held", ConfigField: base + "/tls/certificate", CertificatePath: path + ".pem", PreviousDER: pin.Previous},
			admission.PostTerminalRoleSource{Role: role, Kind: "issuer", Source: "host-b", SnapshotAlias: "central-held", ConfigField: base + "/tls/ca", CertificatePath: path + ".ca.pem", PreviousDER: pin.PreviousCA})
	}
	raw, _ := json.Marshal(map[string]any{"host": "b", "status": "held-central-local-service-owned-not-activated", "roles": roles})
	digest := bytesDigest(raw)
	for i := range c.PostTerminalRoleSources {
		c.PostTerminalRoleSources[i].ConfigSHA256 = digest
	}
	c.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(c.PostTerminalRoleSources)
	p.PostTerminalRoleSources = c.PostTerminalRoleSources
	path := write("central-held.json", raw)
	c.Files["central-held"] = roleFiles{Previous: path, Installed: path}
	p.InstallationSHA = renewalHash(map[string][2]string{"central-held": {digest, digest}})
	if e := c.checkFiles(p, nil); e != nil {
		t.Fatal("actual immutable central file dispatcher rejected", e)
	}
	for name, mutate := range map[string]func(*admission.DIRRenewalPlan){
		"native-pin-leaf": func(q *admission.DIRRenewalPlan) { q.Pins[0].Previous = bytesDigest([]byte("wrong")) },
		"native-pin-spki": func(q *admission.DIRRenewalPlan) { q.Pins[0].LeafKey = bytesDigest([]byte("wrong")) },
		"native-pin-ca":   func(q *admission.DIRRenewalPlan) { q.Pins[0].PreviousCA = bytesDigest([]byte("wrong")) },
		"native-source":   func(q *admission.DIRRenewalPlan) { q.PostTerminalRoleSources[0].Source = "host-a" },
		"native-review": func(q *admission.DIRRenewalPlan) {
			q.PostTerminalHeldGateway.RoleSourcesSHA256 = bytesDigest([]byte("wrong"))
		},
	} {
		t.Run(name, func(t *testing.T) {
			q := p
			q.Pins = append([]admission.RenewalPin(nil), p.Pins...)
			q.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), p.PostTerminalRoleSources...)
			r := *p.PostTerminalHeldGateway
			q.PostTerminalHeldGateway = &r
			mutate(&q)
			if c.checkFiles(q, nil) == nil {
				t.Fatal("native invalid central evidence accepted")
			}
		})
	}
	for _, cert := range c.Certificates {
		if !c.hasRenewalRoleFiles(cert.Role) {
			t.Fatal("missing valid role", cert.Role)
		}
	}
	for _, role := range []string{"writer", "gateway", "external-client/unrelated"} {
		if c.hasRenewalRoleFiles(role) {
			t.Fatal("unexpected role accepted", role)
		}
	}
	// Full 108 ordinary certificate request gate: 98 direct, six already
	// separately native-tested host-held roles, these three central roles, and the retained metadata role.
	full := c
	full.Certificates = append([]admission.RenewalCertificate(nil), c.Certificates...)
	full.Files = map[string]roleFiles{"central-held": c.Files["central-held"]}
	full.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), c.PostTerminalRoleSources...)
	full.PostTerminalHeldGateway = &heldGatewayConfig{Review: c.PostTerminalHeldGateway.Review}
	callback, _, _, _ := metadataCallbackFixture(t)
	full.PostTerminalPublicWebhook = callback.PostTerminalPublicWebhook
	full.PostTerminalTrustAnchors = callback.PostTerminalTrustAnchors
	full.Files[physicalIngressAlias] = callback.Files[physicalIngressAlias]
	full.Files[admission.PublicWebhookRenewalRole] = callback.Files[admission.PublicWebhookRenewalRole]
	full.Certificates = append(full.Certificates, callback.Certificates...)
	full.PostTerminalRoleSources = append(full.PostTerminalRoleSources, callback.PostTerminalRoleSources...)
	for _, host := range []string{"a", "b"} {
		alias := "host-held/pool-" + host
		full.Files[alias] = roleFiles{Previous: path, Installed: path}
		for _, family := range []string{"exclusion-observer", "native-keeper-reader", "storage-keeper-reader"} {
			role := "external-client/" + family + "-" + host
			full.Certificates = append(full.Certificates, admission.RenewalCertificate{Role: role})
			for _, kind := range []string{"leaf", "issuer"} {
				full.PostTerminalRoleSources = append(full.PostTerminalRoleSources, admission.PostTerminalRoleSource{Role: role, Kind: kind, SnapshotAlias: alias, Reference: admission.HostHeldObserverReference})
			}
		}
	}
	for i := 0; i < 98; i++ {
		role := fmt.Sprintf("direct-%d", i)
		if i == 0 {
			role = "writer"
		}
		if i == 1 {
			role = "gateway"
		}
		full.Certificates = append(full.Certificates, admission.RenewalCertificate{Role: role})
		full.Files[role] = roleFiles{Previous: path, Installed: path}
	}
	full.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(full.PostTerminalRoleSources)
	if len(full.Certificates) != 108 {
		t.Fatal("roster size")
	}
	for _, cert := range full.Certificates {
		if !full.hasRenewalRoleFiles(cert.Role) {
			t.Fatal("108-role preflight gap", cert.Role)
		}
	}
	delete(full.Files, "writer")
	if full.hasRenewalRoleFiles("writer") {
		t.Fatal("missing mandatory writer accepted")
	}
	delete(full.Files, "gateway")
	if full.hasRenewalRoleFiles("gateway") {
		t.Fatal("missing mandatory gateway accepted")
	}

	// Independently reseal altered source records to check the typed path
	// semantics rather than only catching a stale signed census hash.
	for name, mutate := range map[string]func(*renewalConfig){
		"missing-pair":    func(q *renewalConfig) { q.PostTerminalRoleSources = q.PostTerminalRoleSources[1:] },
		"wrong-source":    func(q *renewalConfig) { q.PostTerminalRoleSources[0].Source = "host-a" },
		"wrong-reference": func(q *renewalConfig) { q.PostTerminalRoleSources[0].Reference = "other" },
		"wrong-base":      func(q *renewalConfig) { q.PostTerminalRoleSources[0].ConfigBaseDir = "/tmp" },
		"wrong-alias":     func(q *renewalConfig) { q.PostTerminalRoleSources[0].SnapshotAlias = "other" },
		"wrong-path": func(q *renewalConfig) {
			q.PostTerminalRoleSources[0].CertificatePath = strings.Replace(q.PostTerminalRoleSources[0].CertificatePath, "tls-pilot-25290ba6", "tls-pilot-00000000", 1)
		},
		"wrong-pointer": func(q *renewalConfig) {
			q.PostTerminalRoleSources[0].ConfigField = "/roles/operator/operator-writer-client/tls/certificate"
		},
		"wrong-leaf":   func(q *renewalConfig) { q.PostTerminalRoleSources[0].PreviousDER = bytesDigest([]byte("other")) },
		"wrong-issuer": func(q *renewalConfig) { q.PostTerminalRoleSources[1].PreviousDER = bytesDigest([]byte("other")) },
		"wrong-digest": func(q *renewalConfig) { q.PostTerminalRoleSources[0].ConfigSHA256 = bytesDigest([]byte("other")) },
		"duplicate": func(q *renewalConfig) {
			q.PostTerminalRoleSources = append(q.PostTerminalRoleSources, q.PostTerminalRoleSources[0])
		},
		"malformed-direct": func(q *renewalConfig) { q.Files["allocator"] = roleFiles{Previous: path} },
		"changed-staged": func(q *renewalConfig) {
			q.Files["central-held"] = roleFiles{Previous: path, Installed: write("changed-staged.json", append(append([]byte(nil), raw...), ' '))}
		},
		"wrong-boot-source":   func(q *renewalConfig) { q.PostTerminalRoleSources[0].SourceBootID = "other" },
		"missing-held-review": func(q *renewalConfig) { q.PostTerminalHeldGateway = nil },
	} {
		t.Run(name, func(t *testing.T) {
			q := c
			q.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), c.PostTerminalRoleSources...)
			q.Files = map[string]roleFiles{"central-held": c.Files["central-held"]}
			q.PostTerminalHeldGateway = &heldGatewayConfig{Review: c.PostTerminalHeldGateway.Review}
			mutate(&q)
			if q.PostTerminalHeldGateway != nil {
				q.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(q.PostTerminalRoleSources)
			}
			if q.hasRenewalRoleFiles("allocator") {
				t.Fatal("invalid central role accepted")
			}
		})
	}
	for name, change := range map[string][2]string{
		"host":    {`"host":"b"`, `"host":"a"`},
		"status":  {`held-central-local-service-owned-not-activated`, `other`},
		"purpose": {`"purpose":"sslclient"`, `"purpose":"sslserver"`},
		"leaf":    {`"leaf_sha256":"`, `"leaf_sha256":"bad`},
		"spki":    {`"spki_sha256":"`, `"spki_sha256":"bad`},
	} {
		t.Run(name, func(t *testing.T) {
			next := []byte(strings.Replace(string(raw), change[0], change[1], 1))
			q := c
			q.PostTerminalRoleSources = append([]admission.PostTerminalRoleSource(nil), c.PostTerminalRoleSources...)
			for i := range q.PostTerminalRoleSources {
				q.PostTerminalRoleSources[i].ConfigSHA256 = bytesDigest(next)
			}
			q.PostTerminalHeldGateway = &heldGatewayConfig{Review: c.PostTerminalHeldGateway.Review}
			q.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = admission.PostTerminalRoleSourcesDigest(q.PostTerminalRoleSources)
			nextPath := write("altered-"+name+".json", next)
			q.Files = map[string]roleFiles{"central-held": {Previous: nextPath, Installed: nextPath}}
			if q.hasRenewalRoleFiles("allocator") {
				t.Fatal("altered historical record accepted")
			}
		})
	}
	bad := c
	bad.PostTerminalHeldGateway = &heldGatewayConfig{Review: c.PostTerminalHeldGateway.Review}
	bad.PostTerminalHeldGateway.Review.RoleSourcesSHA256 = bytesDigest([]byte("unsigned"))
	if bad.hasRenewalRoleFiles("allocator") {
		t.Fatal("unsigned census accepted")
	}
	bad.PostTerminalHeldGateway.Review = c.PostTerminalHeldGateway.Review
	bad.PostTerminalHeldGateway.Review.TLSReferences = append([]admission.HeldGatewayTLSReference(nil), c.PostTerminalHeldGateway.Review.TLSReferences...)
	bad.PostTerminalHeldGateway.Review.TLSReferences[0].Role = "external-client/wrong-reader"
	if bad.hasRenewalRoleFiles("external-client/gateway-stock-reader") {
		t.Fatal("wrong reviewed gateway reader accepted")
	}
	// A draft or ordinary generic role must not be permitted to rewrite this
	// historical manifest just because the selected leaf rotates.
	changes := map[string]string{}
	for _, pin := range p.Pins {
		changes[pin.Previous] = pin.Installed
	}
	if _, e := roleDocument(raw, changes); e == nil {
		t.Fatal("generic historical rewrite accepted")
	}
}
