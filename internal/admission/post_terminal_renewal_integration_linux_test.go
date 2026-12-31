//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"golang.org/x/sys/unix"
)

type renewalTestRole struct {
	cert RenewalCertificate
	old  string
	tls  tls.Certificate
}
type renewalTestPKI struct {
	t      *testing.T
	dir    string
	serial int64
	ca     *x509.Certificate
	caKey  ed25519.PrivateKey
	caFile string
	roles  map[string]renewalTestRole
	trust  PostTerminalTrustAnchor
}

func newRenewalTestPKI(t *testing.T, scopes []Tier1BirthScope) *renewalTestPKI {
	t.Helper()
	if os.Getenv("GARM_TEST_RENEWAL_PRIVATE_ETC") != "1" {
		return nil
	}
	var stat unix.Statfs_t
	if os.Geteuid() != 0 || unix.Statfs("/etc", &stat) != nil || stat.Type != unix.TMPFS_MAGIC {
		t.Fatal("explicit fixture requires a private root-owned tmpfs /etc, not a system /etc")
	}
	marker, err := os.ReadFile("/etc/.garm-private-renewal-test")
	if err != nil || string(marker) != "isolated fixture\n" {
		t.Fatal("missing fixture-only marker")
	}
	p := &renewalTestPKI{t: t, dir: t.TempDir(), serial: 1, roles: map[string]renewalTestRole{}}
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	p.caKey = key
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "renewal-test-only CA"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(14 * 24 * time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	p.ca, err = x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	p.caFile = p.writePEM("ca", der)
	for _, role := range []string{"writer", "gateway", "allocator", "operator"} {
		p.mint(role, role == "writer", role == "writer" || role == "operator")
	}
	for _, b := range scopes {
		for _, name := range []string{"birth", "owner-client", "owner-server", "provider", "guardian", "custody", "reader", "observer"} {
			p.mint(name+"/"+b.Scope.PoolID, name == "owner-server" || name == "guardian" || name == "custody", false)
		}
		p.mint("external-client/stock-maintenance-provider-"+b.Scope.Host, false, false)
		p.mint("external-server/test-comm-"+b.Scope.Host, true, false)
		p.mint("external-server/test-reader-"+b.Scope.Host, true, false)
	}
	p.mint("external-server/managed-gateway-stock", true, false)
	p.mint("external-client/test-stock-reader", false, false)
	p.mint("external-server/test-stock", true, false)
	// Distinct self-signed CA trust anchor, both leaf epochs signed by same key.
	anchorPub, anchorKey, _ := ed25519.GenerateKey(rand.Reader)
	a := &x509.Certificate{SerialNumber: big.NewInt(10000), Subject: pkix.Name{CommonName: "upstream-stock-ingress test only"}, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(-time.Hour)}
	old, err := x509.CreateCertificate(rand.Reader, a, a, anchorPub, anchorKey)
	if err != nil {
		t.Fatal(err)
	}
	a.SerialNumber = big.NewInt(10001)
	a.NotBefore = now.Add(-time.Hour)
	a.NotAfter = now.Add(7 * 24 * time.Hour)
	next, err := x509.CreateCertificate(rand.Reader, a, a, anchorPub, anchorKey)
	if err != nil {
		t.Fatal(err)
	}
	p.trust = PostTerminalTrustAnchor{Role: "upstream-stock-ingress", Endpoint: "172.31.250.3:18443", IngressExecutableSHA256: evidenceDigest([]byte("fixture ingress binary")), PreviousConfigCertificatePath: "/fixture/old-anchor.pem", InstalledConfigCertificatePath: "/fixture/new-anchor.pem", Previous: p.writePEM("old-anchor", old), Installed: p.writePEM("next-anchor", next)}
	return p
}
func (p *renewalTestPKI) writePEM(label string, der []byte) string {
	p.t.Helper()
	path := filepath.Join(p.dir, strings.ReplaceAll(label, "/", "-")+".pem")
	if e := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0600); e != nil {
		p.t.Fatal(e)
	}
	return path
}
func (p *renewalTestPKI) mint(role string, server, expired bool) {
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	use := x509.ExtKeyUsageClientAuth
	if server {
		use = x509.ExtKeyUsageServerAuth
	}
	p.serial++
	leaf := &x509.Certificate{SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "test/" + role}, NotBefore: now.Add(-48 * time.Hour), NotAfter: now.Add(7 * 24 * time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	if expired {
		leaf.NotAfter = now.Add(-time.Hour)
	}
	old, e := x509.CreateCertificate(rand.Reader, leaf, p.ca, pub, p.caKey)
	if e != nil {
		p.t.Fatal(e)
	}
	next := old
	if expired {
		p.serial++
		leaf.SerialNumber = big.NewInt(p.serial)
		leaf.NotBefore = now.Add(-time.Hour)
		leaf.NotAfter = now.Add(7 * 24 * time.Hour)
		next, e = x509.CreateCertificate(rand.Reader, leaf, p.ca, pub, p.caKey)
		if e != nil {
			p.t.Fatal(e)
		}
	}
	p.roles[role] = renewalTestRole{cert: RenewalCertificate{Role: role, Previous: p.writePEM(role+"-old", old), PreviousCA: p.caFile, Installed: p.writePEM(role+"-next", next), InstalledCA: p.caFile}, old: evidenceDigest(old), tls: tls.Certificate{Certificate: [][]byte{next, p.ca.Raw}, PrivateKey: key}}
}
func (p *renewalTestPKI) tlsPair(handler http.Handler, server, client string) (*httptest.Server, *tls.Config) {
	roots := x509.NewCertPool()
	roots.AddCert(p.ca)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{p.roles[server].tls}, ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	p.t.Cleanup(srv.Close)
	return srv, &tls.Config{Certificates: []tls.Certificate{p.roles[client].tls}, RootCAs: roots, MinVersion: tls.VersionTLS13}
}
func (p *renewalTestPKI) marker(path, value string) {
	p.t.Helper()
	f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0444)
	if e != nil {
		p.t.Fatal(e)
	}
	if _, e = f.WriteString(value + "\n"); e != nil {
		p.t.Fatal(e)
	}
	if e = f.Close(); e != nil {
		p.t.Fatal(e)
	}
}

type renewalTestLane struct {
	commission    *httptest.Server
	commissionTLS *tls.Config
	physical      *httptest.Server
	physicalTLS   *tls.Config
	target        dirinventory.ClientConfig
	scope         Tier1BirthScope
}

func (p *renewalTestPKI) integrate(ctx context.Context, writer *SQLiteStore, path, identity string, prior ProspectivePilotProof, priorStatus Tier1ActiveStatusReport, stockCfg stockidentity.Configuration, lanes []renewalTestLane, reviewer ed25519.PrivateKey, stockBinary string, public *publicWebhookFixture) {
	p.t.Helper()
	t := p.t
	// The preceding fixture has a synthetic clock for lock expiry. Actual
	// renewed read-only observations and signed witnesses use wall time.
	if delay := time.Until(prior.GatewaySuccessorExclusionRelease.ReleasedAt.Add(2 * time.Second)); delay > 0 {
		time.Sleep(delay)
	}
	writer.now = time.Now
	prior.ObservedAt = time.Now().UTC()
	pub, fence, _ := ed25519.GenerateKey(rand.Reader)
	p.marker("/etc/garm-tier1-fence-ed25519", hex.EncodeToString(pub))
	floor := time.Now().UTC().Add(48 * time.Hour)
	// Old and staged ingress config snapshots bind actual same-scope recipe.
	oldAnchor, _ := readRenewalCertificate(p.trust.Previous)
	newAnchor, _ := readRenewalCertificate(p.trust.Installed)
	p.trust.PreviousConfig = filepath.Join(p.dir, "old-ingress-config.json")
	p.trust.InstalledConfig = filepath.Join(p.dir, "next-ingress-config.json")
	doc := map[string]any{"Controller": prior.ControllerID, "PublicListen": "192.0.2.1:443", "PrivateListen": "127.0.0.1:8443", "Upstream": p.trust.Endpoint, "StockCertificate": p.trust.PreviousConfigCertificatePath, "StockFingerprint": evidenceDigest(oldAnchor.Raw), "Pending": true, "ExpiresAt": time.Now().UTC().Add(-time.Hour).Format(time.RFC3339)}
	if public != nil {
		doc["PublicCertificate"] = public.chain.SourceCertificatePath
	}
	raw, _ := json.Marshal(doc)
	if e := os.WriteFile(p.trust.PreviousConfig, raw, 0600); e != nil {
		t.Fatal(e)
	}
	doc["ExpiresAt"] = time.Now().UTC().Add(2 * time.Hour).Format(time.RFC3339)
	doc["StockCertificate"] = p.trust.InstalledConfigCertificatePath
	doc["StockFingerprint"] = evidenceDigest(newAnchor.Raw)
	raw, _ = json.Marshal(doc)
	if e := os.WriteFile(p.trust.InstalledConfig, raw, 0600); e != nil {
		t.Fatal(e)
	}
	req := DIRRenewalRequest{PostTerminal: &prior, PostTerminalIdentityFile: identity, PostTerminalValidThrough: &floor,
		PostTerminalManagedEvidenceSHA256: evidenceDigest([]byte("simulated managed stage fixture")), RecipeSHA: evidenceDigest([]byte("recipe")), InstallationSHA: evidenceDigest([]byte("installation")), StockBinary: stockBinary,
		Readers: map[string]RenewalInventoryPin{}, PostTerminalRoleRoster: map[string]string{}, PostTerminalTrustAnchors: []PostTerminalTrustAnchor{p.trust}}
	for name, r := range p.roles {
		req.Certificates = append(req.Certificates, r.cert)
		req.PostTerminalRoleRoster[name] = r.old
		req.PostTerminalRoleSources = append(req.PostTerminalRoleSources, PostTerminalRoleSource{Role: name, Kind: "leaf", Source: "fixture", SnapshotAlias: "fixture", ConfigField: "/certificate", ConfigSHA256: evidenceDigest([]byte("config")), CertificatePath: r.cert.Previous, PreviousDER: r.old}, PostTerminalRoleSource{Role: name, Kind: "issuer", Source: "fixture", SnapshotAlias: "fixture", ConfigField: "/ca", ConfigSHA256: evidenceDigest([]byte("config")), CertificatePath: r.cert.PreviousCA, PreviousDER: evidenceDigest(p.ca.Raw)})
	}
	if public != nil {
		input, cert := public.write(t, p.dir)
		oldConfig, err := os.ReadFile(p.trust.PreviousConfig)
		if err != nil {
			t.Fatal(err)
		}
		req.PostTerminalPublicWebhook = &input
		req.Certificates = append(req.Certificates, cert)
		leaf := public.review.RouteLeafSHA256["webhook"]
		req.PostTerminalRoleRoster[PublicWebhookRenewalRole] = leaf
		req.PostTerminalRoleSources = append(req.PostTerminalRoleSources, PostTerminalRoleSource{Role: PublicWebhookRenewalRole, Kind: "leaf", Source: input.SourceHost, SnapshotAlias: "external-trust/upstream-stock-ingress", ConfigField: "/PublicCertificate", ConfigSHA256: evidenceDigest(oldConfig), CertificatePath: input.SourceCertificatePath, PreviousDER: leaf})
		bad := req
		bad.PostTerminalPublicWebhook = nil
		if _, err := writer.PlanPostTerminalRenewal(ctx, bad); err == nil {
			t.Fatal("missing public chain accepted")
		}
	}
	for _, l := range lanes {
		req.Readers[l.scope.Scope.PoolID] = RenewalInventoryPin{EndpointSHA: evidenceDigest([]byte(l.target.Endpoint)), ServerSPKI: l.target.ServerSPKI}
	}
	if _, e := writer.PlanDormantRenewal(ctx, req); e == nil {
		t.Fatal("ordinary dormant path accepted explicit renewal")
	}
	bad := req
	bad.Certificates = bad.Certificates[1:]
	if _, e := writer.PlanPostTerminalRenewal(ctx, bad); e == nil {
		t.Fatal("incomplete roster accepted")
	}
	bad = req
	bad.PostTerminalTrustAnchors = nil
	if _, e := writer.PlanPostTerminalRenewal(ctx, bad); e == nil {
		t.Fatal("missing trust anchor accepted")
	}
	plan, e := writer.PlanPostTerminalRenewal(ctx, req)
	if e != nil {
		t.Fatal("actual plan", e)
	}
	if public != nil && plan.PostTerminalPublicWebhookChain == nil {
		t.Fatal("public chain omitted from native plan")
	}
	w := DIRRenewalWitness{Plan: plan.Digest(), Fence: evidenceDigest([]byte("fenced test only")), Queue: evidenceDigest([]byte("empty test only")), Installed: plan.InstallationSHA, Observed: time.Now().Unix()}
	if os.Getenv("GARM_TEST_RENEWAL_OFFLINE_APPROVAL") == "1" {
		if signer := os.Getenv("GARM_TEST_RENEWAL_OFFLINE_SIGNER"); signer != "" {
			w = p.offlineSignerFixture(ctx, signer, plan, w, fence, reviewer)
		} else {
			approval, err := NewPostTerminalOfflineApproval(plan, fence, time.Now().UTC())
			if err != nil {
				t.Fatal("exact plan offline approval", err)
			}
			w.Observed = time.Now().Unix()
			w.PostTerminalOfflineApproval = &approval
			if !w.ValidPostTerminalOfflineWitnessForReview(plan, time.Now().UTC()) {
				t.Fatal("unsigned fresh reviewer witness rejected")
			}
			w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalOfflineReviewerSigningBytes(w)))
		}
	} else {
		w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalRenewalSigningBytes(w)))
		w.Signature = hex.EncodeToString(ed25519.Sign(fence, PostTerminalFenceSigningBytes(w)))
	}
	if plan.Authorize(w) == nil {
		t.Fatal("authorization accepted without exact root floor")
	}
	p.marker("/etc/garm-tier1-renewal-"+prior.LineageID, plan.Digest())
	if plan.Authorize(w) != nil {
		t.Fatal("exact root floor authorization refused")
	}
	// Fresh authenticated loopback host readers and stock inventory after the
	// signed fence. No real provider/controller/planning effects occur.
	stock, e := stockidentity.ObserveEmptyManagedInventory(ctx, stockCfg)
	if e != nil {
		t.Fatal("new stock read", e)
	}
	var observations []DormantBirthLaneEvidence
	for _, l := range lanes {
		b, _ := plan.Next.PendingBirthScope(l.scope.Scope.PoolID)
		commission, e := dircommission.Observe(ctx, l.commission.URL, b.CommissionerSPKI, l.commissionTLS, b.Scope)
		if e != nil {
			t.Fatal("new commission read", e)
		}
		client, e := dirinventory.NewClient(l.target, l.physicalTLS)
		if e != nil {
			t.Fatal(e)
		}
		physical, e := client.ObserveEmpty(ctx)
		client.Close()
		if e != nil {
			t.Fatal(e)
		}
		observations = append(observations, DormantBirthLaneEvidence{Commission: commission, Physical: physical, PhysicalEndpoint: l.target.Endpoint, PhysicalServerSPKI: l.target.ServerSPKI, Pool: stock.Pool(b.Scope.PoolID)})
	}
	badWitness := w
	badWitness.Signature = hex.EncodeToString(make([]byte, 64))
	if e = writer.ApplyPostTerminalRenewal(ctx, req, badWitness, observations, stock); e == nil {
		t.Fatal("bad fence signature accepted")
	}
	if w.PostTerminalOfflineApproval != nil {
		badWitness = w
		badApproval := *w.PostTerminalOfflineApproval
		badApproval.Nonce = evidenceDigest([]byte("tampered permit"))
		badWitness.PostTerminalOfflineApproval = &badApproval
		badWitness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalOfflineReviewerSigningBytes(badWitness)))
		if e = writer.ApplyPostTerminalRenewal(ctx, req, badWitness, observations, stock); e == nil {
			t.Fatal("fresh reviewer masked invalid owner permit")
		}
		badWitness = w
		badWitness.Observed = time.Now().Add(-31 * time.Second).Unix()
		badWitness.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(reviewer, PostTerminalOfflineReviewerSigningBytes(badWitness)))
		if e = writer.ApplyPostTerminalRenewal(ctx, req, badWitness, observations, stock); e == nil {
			t.Fatal("stale live reviewer witness accepted")
		}
	}
	if e = writer.ApplyPostTerminalRenewal(ctx, req, w, observations, stock); e != nil {
		t.Fatal("actual offline apply", e)
	}
	receipt, e := writer.ReadDormantRenewal(ctx)
	if e != nil || !receipt.ValidPostTerminalTransition() {
		t.Fatal("actual readback", e)
	}
	if e = writer.ApplyPostTerminalRenewal(ctx, req, w, observations, stock); e == nil {
		t.Fatal("renewal replay accepted")
	}
	if VerifyPostTerminalRenewalPlatformRecords(receipt) {
		t.Fatal("unsealed native receipt accepted by supervisor")
	}
	p.marker("/etc/garm-tier1-sealed-"+prior.LineageID, receipt.Digest())
	if !VerifyPostTerminalRenewalPlatformRecords(receipt) {
		t.Fatal("sealed exact native receipt rejected by supervisor")
	}
	altered := receipt
	altered.Plan.PostTerminalEpoch++
	if VerifyPostTerminalRenewalPlatformRecords(altered) {
		t.Fatal("altered native receipt accepted by supervisor")
	}
	if e = writer.Close(); e != nil {
		t.Fatal(e)
	}
	if old, e := OpenActiveTier1WriterSQLite(ctx, path, identity, prior.AuthorityID); e == nil {
		old.Close()
		t.Fatal("old authority opened renewed ledger")
	}
	next, e := OpenActiveTier1WriterSQLite(ctx, path, identity, plan.Next.WriterAuthorityID)
	if e != nil {
		t.Fatal("new authority reopen", e)
	}
	defer next.Close()
	status, e := next.InspectActiveTier1Status(ctx)
	if e != nil || status.Generation != 2 || !status.GrantsPaused || status.PendingOperationCount != 0 {
		t.Fatal("new native status", e)
	}
	observed, e := InspectPausedProspectivePilot(ctx, path, identity, PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: status})
	if e != nil || observed.Prospective.PostTerminalRenewal == nil || !observed.Prospective.ValidAuditSuffix() {
		t.Fatal("new generation WAL proof", e)
	}
	if observed.Prospective.PostTerminalRenewal.Digest() != receipt.Digest() || observed.Prospective.LedgerInode != prior.LedgerInode {
		t.Fatal("renewed receipt/custody mismatch")
	}
	// Only this explicit private tmpfs fixture can export synthetic evidence
	// to a separately compiled managed-package integration test. This key
	// was generated by this test, not read from any actual deployment.
	if os.Getenv("GARM_TEST_RENEWAL_EXPORT") == "1" {
		oldConfig, e := os.ReadFile(p.trust.PreviousConfig)
		if e != nil {
			t.Fatal(e)
		}
		newConfig, e := os.ReadFile(p.trust.InstalledConfig)
		if e != nil {
			t.Fatal(e)
		}
		newAnchor, e := readRenewalCertificate(p.trust.Installed)
		if e != nil {
			t.Fatal(e)
		}
		out := struct {
			Receipt                      DIRRenewalReceipt
			Prior                        ProspectivePilotProof
			PriorObservation             PilotWriterObservation
			Current                      PilotWriterObservation
			FixtureReviewerPrivateKeyHex string
			HistoricalPhysicalConfig     []byte
			InitialPhysicalConfig        []byte
			RenewedUpstreamDER           []byte
		}{receipt, prior, PilotWriterObservation{ObservedAt: prior.ObservedAt, Status: priorStatus, Prospective: &prior}, observed, hex.EncodeToString(reviewer), oldConfig, newConfig, newAnchor.Raw}
		data, e := json.Marshal(out)
		if e != nil {
			t.Fatal(e)
		}
		f, e := os.OpenFile("/etc/.garm-private-renewal-output.json", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = f.Write(data); e != nil {
			f.Close()
			t.Fatal(e)
		}
		if e = f.Close(); e != nil {
			t.Fatal(e)
		}
	}
	t.Logf("actual fixture native renewal plan/apply/readback/reopen/proof PASS, generation %d audit %d (%s)", status.Generation, status.AuditSequence, fmt.Sprintf("%.12s", receipt.Digest()))
}

// offlineSignerFixture uses only the local fixture-generated synthetic keys
// and the exact native plan. The caller is the opt-in private tmpfs /etc
// fixture; no system or deployment keys are read or written.
func (p *renewalTestPKI) offlineSignerFixture(ctx context.Context, signer string, plan DIRRenewalPlan, w DIRRenewalWitness, fence, reviewer ed25519.PrivateKey) DIRRenewalWitness {
	t := p.t
	t.Helper()
	if !filepath.IsAbs(signer) {
		t.Fatal("fixture signer must be an absolute path")
	}
	dir := t.TempDir()
	write := func(name string, data []byte) {
		if e := os.WriteFile(filepath.Join(dir, name), data, 0600); e != nil {
			t.Fatal(e)
		}
	}
	jsonFile := func(name string, v any) {
		raw, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		write(name, raw)
	}
	keyFile := func(name string, key ed25519.PrivateKey) {
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		defer clear(raw)
		write(name, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}))
	}
	run := func(ok bool, mode, key, input string) {
		cmd := exec.CommandContext(ctx, signer, mode, key, input)
		cmd.Dir = dir
		raw, e := cmd.CombinedOutput()
		if (e == nil) != ok {
			t.Fatalf("fixture signer %s exit=%v: %s", mode, e, raw)
		}
	}
	read := func(name string) []byte {
		path := filepath.Join(dir, name)
		info, e := os.Lstat(path)
		if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatalf("fixture signer output %s not private: %v", name, e)
		}
		raw, e := os.ReadFile(path)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	const planFile = "post-terminal-renewal-plan.json"
	const approvalFile = "post-terminal-renewal-owner-approval.json"
	const witnessFile = "unsigned-witness.json"
	const reviewedFile = "post-terminal-renewal-offline-reviewed-witness.json"
	jsonFile(planFile, plan)
	keyFile("owner.pem", fence)
	keyFile("reviewer.pem", reviewer)
	// The original reviewer cannot issue an owner approval, and a signer
	// must not overwrite an already returned permit.
	run(false, "post-terminal-renewal-offline-approval", "reviewer.pem", planFile)
	if _, e := os.Lstat(filepath.Join(dir, approvalFile)); !os.IsNotExist(e) {
		t.Fatal("refused owner approval created output")
	}
	run(true, "post-terminal-renewal-offline-approval", "owner.pem", planFile)
	raw := read(approvalFile)
	run(false, "post-terminal-renewal-offline-approval", "owner.pem", planFile)
	if !bytes.Equal(raw, read(approvalFile)) {
		t.Fatal("fixture signer overwrote owner approval")
	}
	var approval PostTerminalOfflineApproval
	if e := json.Unmarshal(raw, &approval); e != nil {
		t.Fatal(e)
	}
	w.Observed = time.Now().Unix()
	w.PostTerminalOfflineApproval = &approval
	jsonFile(witnessFile, w)
	run(false, "post-terminal-renewal-reviewer", "reviewer.pem", witnessFile)
	run(false, "post-terminal-renewal-fence", "owner.pem", witnessFile)
	run(false, "post-terminal-renewal-offline-reviewer", "owner.pem", witnessFile)
	run(true, "post-terminal-renewal-offline-reviewer", "reviewer.pem", witnessFile)
	raw = read(reviewedFile)
	run(false, "post-terminal-renewal-offline-reviewer", "reviewer.pem", witnessFile)
	if !bytes.Equal(raw, read(reviewedFile)) {
		t.Fatal("fixture signer overwrote reviewer witness")
	}
	var result DIRRenewalWitness
	if e := json.Unmarshal(raw, &result); e != nil || !(DIRRenewalReceipt{Plan: plan, Witness: result, Applied: time.Now().UTC()}).ValidPostTerminalTransition() {
		t.Fatal("fixture CLI did not produce verifiable exact witness", e)
	}
	t.Log("offline owner approval + live reviewer signroutes CLI round-trip PASS")
	return result
}

var _ = nativeidentity.Fingerprint
