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
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func TestPostTerminalHeldGatewayStrictSuccessor(t *testing.T) {
	root := t.TempDir()
	write := func(name string, data []byte) string {
		t.Helper()
		path := filepath.Join(root, name)
		if e := os.MkdirAll(filepath.Dir(path), 0700); e != nil {
			t.Fatal(e)
		}
		if e := os.WriteFile(path, data, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	marshal := func(v any) []byte {
		t.Helper()
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture CA"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(72 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	ca, e = x509.ParseCertificate(caDER)
	if e != nil {
		t.Fatal(e)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caPath := write("staged-ca.pem", caPEM)
	c := renewalConfig{Files: map[string]roleFiles{}}
	p := admission.DIRRenewalPlan{NextGeneration: 2}
	tlsMap := map[string]securefiles.TLSFiles{}
	leafBytes := map[string][]byte{}
	for i, item := range []struct{ role, field string }{
		{"gateway", "/active_tier1_writer/gateway_tls"}, {"allocator", "/active_tier1_writer/allocator_tls"}, {"external-server/managed-gateway-stock", "/server_tls"}, {"external-client/fixture-stock-reader", "/garm/tls"},
	} {
		lpub, _, _ := ed25519.GenerateKey(rand.Reader)
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: item.role}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour)}
		der, e := x509.CreateCertificate(rand.Reader, tmpl, ca, lpub, key)
		if e != nil {
			t.Fatal(e)
		}
		parsed, e := x509.ParseCertificate(der)
		if e != nil {
			t.Fatal(e)
		}
		leafBytes[item.role] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		leaf := write("role-"+big.NewInt(int64(i)).String()+".pem", leafBytes[item.role])
		p.Pins = append(p.Pins, admission.RenewalPin{Role: item.role, Previous: bytesDigest(der), Installed: bytesDigest(der), PreviousCA: bytesDigest(caDER), InstalledCA: bytesDigest(caDER), LeafKey: bytesDigest(parsed.RawSubjectPublicKeyInfo)})
		c.Certificates = append(c.Certificates, admission.RenewalCertificate{Role: item.role, Previous: leaf, PreviousCA: caPath, Installed: leaf, InstalledCA: caPath})
		tlsMap[item.role] = securefiles.TLSFiles{CA: "/run/controlplane/config/ca.pem", Certificate: "/run/controlplane/config/" + filepath.Base(leaf), Key: "/run/controlplane/config/" + filepath.Base(leaf) + ".key"}
	}
	proxyPin := bytesDigest([]byte("proxy SPKI fixture"))
	p.Pins = append(p.Pins, admission.RenewalPin{Role: "external-server/fixture-proxy", LeafKey: proxyPin})
	s := admission.Tier1ActivationSpec{ControllerID: "fixture", LineageID: bytesDigest([]byte("lineage")), QualificationID: bytesDigest([]byte("qualification")), WriterAuthorityID: bytesDigest([]byte("old writer")), OperatorClientLeaf: bytesDigest([]byte("operator")), GatewayClientLeaf: pinFor(p, "gateway").Previous, AllocatorClientLeaf: pinFor(p, "allocator").Previous}
	old := heldGatewayPlan{Controller: s.ControllerID, Gateway: s.GatewayClientLeaf, Allocator: s.AllocatorClientLeaf, Writer: s.WriterAuthorityID, Operator: s.OperatorClientLeaf, Server: pinFor(p, "external-server/managed-gateway-stock").Previous, ManagedReader: proxyPin, WriterEndpoint: "https://172.31.254.2:9440", Status: "HELD, not executable gateway configuration",
		Missing: []string{"expected_lineage_id: independent ledger observation", "expected_qualification_id: independently reviewed activation result", "expected_generation: actual active writer readback", "post-restart route listener: fresh reviewed exact generation"}, Pools: map[string]heldGatewayPool{}, AllocatorLoop: heldGatewayAllocator{Interval: 60, TTL: 60}}
	for i := 0; i < 2; i++ {
		n := big.NewInt(int64(i)).String()
		sc := dircommission.Scope{PoolID: "pool" + n, Host: "host" + n, RepositoryID: "repo" + n, RepositoryNumericID: int64(i + 1)}
		a := admission.StockProviderAuthority{Controller: s.ControllerID, PoolID: sc.PoolID, ProviderName: "provider" + n, ClientFingerprint: bytesDigest([]byte("provider" + n))}
		b := admission.Tier1BirthScope{Scope: sc, Authority: a, Resources: admission.Resources{CPU: 1000, RAM: 1024}, Execution: admission.ExecutionImage{Flavor: "small", Image: "fixture", Fingerprint: "image", Profiles: []string{"default"}, Type: "container", Arch: "amd64"}}
		s.BirthScopes = append(s.BirthScopes, b)
		old.Authorities = append(old.Authorities, a)
		old.TestScope = append(old.TestScope, heldGatewayScope{Label: "pair" + n, Max: 1, Repo: sc.RepositoryNumericID, UUID: sc.RepositoryID, WorkflowID: int64(i + 1), WorkflowRef: "fixture"})
		old.AllocatorLoop.Repositories = append(old.AllocatorLoop.Repositories, sc.RepositoryID)
		old.Pools[sc.PoolID] = heldGatewayPool{Host: sc.Host, CPU: 1000, RAM: 1024, Flavor: b.Execution.Flavor, Image: b.Execution.Image, Fingerprint: b.Execution.Fingerprint, Profiles: b.Execution.Profiles, Type: b.Execution.Type, Arch: b.Execution.Arch}
	}
	p.Original.Spec = s
	p.Next = s
	p.Next.WriterAuthorityID = bytesDigest([]byte("new writer"))
	next := stagedGatewayPlan{Controller: s.ControllerID, Listen: "127.0.0.1:9443", Pools: old.Pools, Authorities: old.Authorities, AllocatorLoop: old.AllocatorLoop}
	next.Writer.Endpoint = "https://172.31.248.1:19440"
	next.Writer.RelayTLSServerName = "172.31.254.2"
	next.Writer.Lineage = s.LineageID
	next.Writer.Qualification = s.QualificationID
	next.Writer.Generation = 2
	next.Writer.Server = p.Next.WriterAuthorityID
	next.Writer.Pools = []string{"pool0", "pool1"}
	next.Writer.GatewayTLS = tlsMap["gateway"]
	next.Writer.AllocatorTLS = tlsMap["allocator"]
	next.ServerTLS = tlsMap["external-server/managed-gateway-stock"]
	next.Garm.Proxy = true
	next.Garm.Endpoint = "https://127.0.0.1:9445"
	next.Garm.ServerKey = proxyPin
	next.Garm.Providers = []string{"provider0", "provider1"}
	next.Garm.TLS = tlsMap["external-client/fixture-stock-reader"]
	r := admission.PostTerminalHeldGatewayReview{ConfigDirectory: filepath.Join(root, "control/deployment/controller-config"), OriginalWriterEndpoint: old.WriterEndpoint, WriterRelayEndpoint: next.Writer.Endpoint, WriterRelayTLSServerName: next.Writer.RelayTLSServerName, ManagedStockEndpoint: next.Garm.Endpoint, NativeListen: next.Listen, ManagedStockServerSPKI: proxyPin, ManagedStockServerRole: "external-server/fixture-proxy"}
	for _, item := range []struct{ base, role string }{
		{"/active_tier1_writer/gateway_tls", "gateway"}, {"/active_tier1_writer/allocator_tls", "allocator"}, {"/server_tls", "external-server/managed-gateway-stock"}, {"/garm/tls", "external-client/fixture-stock-reader"},
	} {
		tls := tlsMap[item.role]
		cert, _ := c.certificate(item.role)
		r.TLSReferences = append(r.TLSReferences, admission.HeldGatewayTLSReference{Field: item.base + "/certificate", Role: item.role, Kind: "leaf", ConfigPath: tls.Certificate, StagedPublicPEM: cert.Installed}, admission.HeldGatewayTLSReference{Field: item.base + "/ca", Role: item.role, Kind: "issuer", ConfigPath: tls.CA, StagedPublicPEM: cert.InstalledCA})
	}
	p.PostTerminalHeldGateway = &r
	readerRole := "external-client/fixture-stock-reader"
	readerPin := pinFor(p, readerRole)
	readerCert, _ := c.certificate(readerRole)
	oldSource := marshal(map[string]any{"roles": map[string]any{"gateway": map[string]any{"gateway-stock-reader": map[string]any{"leaf_sha256": readerPin.Previous, "spki_sha256": readerPin.LeafKey, "tls": securefiles.TLSFiles{CA: caPath, Certificate: readerCert.Previous, Key: readerCert.Previous + ".key"}}}}})
	sourcePath := write("central-held.json", oldSource)
	c.Files["central-held"] = roleFiles{Previous: sourcePath, Installed: sourcePath}
	p.PostTerminalRoleSources = []admission.PostTerminalRoleSource{
		{Role: readerRole, Kind: "leaf", ConfigField: "/roles/gateway/gateway-stock-reader/tls/certificate", SnapshotAlias: "central-held", ConfigSHA256: bytesDigest(oldSource), CertificatePath: readerCert.Previous},
		{Role: readerRole, Kind: "issuer", ConfigField: "/roles/gateway/gateway-stock-reader/tls/ca", SnapshotAlias: "central-held", ConfigSHA256: bytesDigest(oldSource), CertificatePath: caPath},
	}
	doc, ok := roleDocument(marshal(next), nil)
	if ok != nil {
		t.Fatal(ok)
	}
	if !c.checkHeldCentralCustodyManifest(oldSource, oldSource, p) {
		t.Fatal("genuine immutable historical manifest rejected")
	}
	renewed := p
	renewed.Pins = append([]admission.RenewalPin(nil), p.Pins...)
	for i := range renewed.Pins {
		if renewed.Pins[i].Role == readerRole {
			renewed.Pins[i].Installed = bytesDigest([]byte("renewed same-key reader DER"))
		}
	}
	renewed.InstallationSHA = renewalHash(map[string][2]string{"central-held": {bytesDigest(oldSource), bytesDigest(oldSource)}})
	// A rotated leaf must not force rewriting the historical custody document.
	// Exercise the actual checkFiles dispatcher, not only the helper.
	if e := c.checkFiles(renewed, nil); e != nil {
		t.Fatal("immutable central manifest rejected with changed reader DER", e)
	}
	alteredSource := append(append([]byte(nil), oldSource...), ' ')
	if c.checkHeldCentralCustodyManifest(oldSource, alteredSource, p) {
		t.Fatal("altered historical manifest accepted")
	}
	if !c.checkHeldGatewayTransition(old, next, doc, p) {
		t.Fatal("valid prospective held -> reviewed staged successor rejected")
	}
	changed := next
	changed.Writer.Endpoint = old.WriterEndpoint
	if c.checkHeldGatewayTransition(old, changed, doc, p) {
		t.Fatal("direct writer endpoint accepted in managed gateway")
	}
	changed = next
	changed.Writer.RelayTLSServerName = "172.31.254.3"
	if c.checkHeldGatewayTransition(old, changed, doc, p) {
		t.Fatal("unrelated writer TLS identity accepted")
	}
	changed = next
	changed.Writer.Generation = 1
	if c.checkHeldGatewayTransition(old, changed, doc, p) {
		t.Fatal("generation one accepted")
	}
	changed = next
	changed.Garm.ServerKey = bytesDigest([]byte("another proxy"))
	if c.checkHeldGatewayTransition(old, changed, doc, p) {
		t.Fatal("unrelated proxy pin accepted")
	}
	changed = next
	changed.Garm.Endpoint = "https://127.0.0.1:1"
	if c.checkHeldGatewayTransition(old, changed, doc, p) {
		t.Fatal("changed route accepted")
	}
	wrongOld := old
	wrongOld.Writer = bytesDigest([]byte("wrong"))
	if c.checkHeldGatewayTransition(wrongOld, next, doc, p) {
		t.Fatal("unrelated historical writer accepted")
	}
	wrongOld = old
	wrongOld.ManagedReader = readerPin.Previous
	if c.checkHeldGatewayTransition(wrongOld, next, doc, p) {
		t.Fatal("reader leaf substituted for managed proxy SPKI")
	}
	changed = next
	changed.Writer.GatewayTLS.Certificate = tlsMap["allocator"].Certificate
	changedDoc, e := roleDocument(marshal(changed), nil)
	if e != nil {
		t.Fatal(e)
	}
	if c.checkHeldGatewayTransition(old, changed, changedDoc, p) {
		t.Fatal("different staged certificate role accepted")
	}
	rawOld := marshal(old)
	if _, ok := strictHeldDocument(rawOld, &wrongOld); !ok {
		t.Fatal("genuine old schema rejected")
	}
	if _, ok := strictHeldDocument([]byte(strings.Replace(string(rawOld), `"controller":`, `"Controller":`, 1)), &wrongOld); ok {
		t.Fatal("case variant accepted")
	}
	if _, ok := strictHeldDocument([]byte(strings.Replace(string(rawOld), `"controller":`, `"active_tier1_writer":{},"controller":`, 1)), &wrongOld); ok {
		t.Fatal("fabricated old active config accepted")
	}
	// Sealed gateway server has a historical fingerprint field and immutable
	// actual public certificate, not a fictitious JSON path.
	gw := pinFor(p, "external-server/managed-gateway-stock")
	base := filepath.Dir(r.ConfigDirectory)
	leafPath := write("control/deployment/supervisor-admin/initial-provider-tls/gateway-server-cert.pem", leafBytes[gw.Role])
	issuerPath := write("control/deployment/garm-config/provider-fixture-ca.pem", caPEM)
	measure := func(path string, data []byte) admission.HeldGatewayPublicFile {
		info, e := os.Stat(path)
		if e != nil {
			t.Fatal(e)
		}
		s := info.Sys().(*syscall.Stat_t)
		return admission.HeldGatewayPublicFile{Path: path, Device: uint64(s.Dev), Inode: s.Ino, UID: s.Uid, GID: s.Gid, PEMSHA256: bytesDigest(data)}
	}
	r.SealedLeafSource = measure(leafPath, leafBytes[gw.Role])
	r.SealedIssuerSource = measure(issuerPath, caPEM)
	if filepath.Dir(base) == "" {
		t.Fatal("invalid test base")
	}
	receipt := marshal(map[string]any{"Stage": map[string]any{"GatewayServerLeafSHA256": gw.Previous}})
	r.SealedStockReceiptSHA256 = bytesDigest(receipt)
	c.PostTerminalHeldGateway = &heldGatewayConfig{Review: r}
	rdoc, e := roleDocument(receipt, nil)
	if e != nil {
		t.Fatal(e)
	}
	ref := admission.PostTerminalRoleSource{Role: gw.Role, Kind: "leaf", Reference: "sealed-gateway-pin", SnapshotAlias: "sealed-stock-gateway", ConfigField: "/Stage/GatewayServerLeafSHA256", ConfigSHA256: r.SealedStockReceiptSHA256, CertificatePath: leafPath, PreviousDER: gw.Previous}
	if !c.heldGatewayPinSource(rdoc, ref) {
		t.Fatal("real typed fixed sealed leaf rejected")
	}
	ref.Kind = "issuer"
	ref.CertificatePath = issuerPath
	ref.PreviousDER = gw.PreviousCA
	if !c.heldGatewayPinSource(rdoc, ref) {
		t.Fatal("real fixed sealed issuer rejected")
	}
	c.PostTerminalHeldGateway.Review.SealedIssuerSource.Inode++
	if c.heldGatewayPinSource(rdoc, ref) {
		t.Fatal("unmeasured issuer accepted")
	}
}
