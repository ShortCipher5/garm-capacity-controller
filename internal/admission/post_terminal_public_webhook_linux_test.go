//go:build linux

package admission

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
)

type publicWebhookFixture struct {
	chain                       PostTerminalPublicWebhookChain
	review                      publicRouteReview
	observed                    publicRouteEvidence
	done                        time.Time
	planID, lineage, controller string
	reviewer                    ed25519.PrivateKey
}

func publicWebhookTestFixture(t *testing.T, controller, lineage, plan string, reviewer ed25519.PrivateKey, now time.Time) publicWebhookFixture {
	t.Helper()
	digest := func(s string) string { return evidenceDigest([]byte(s)) }
	var certs []*x509.Certificate
	var key ed25519.PrivateKey
	// Exact four presented certs + separate self-signed root. This synthetic
	// hierarchy mirrors the chain shape, not the site's actual certificates.
	for i := 0; i < 5; i++ {
		pub, k, _ := ed25519.GenerateKey(rand.Reader)
		template := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 1)),
			Subject: pkix.Name{CommonName: "fixture only"}, NotBefore: now.Add(-72 * time.Hour), NotAfter: now.Add(10 * 24 * time.Hour),
			IsCA: i < 4, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature}
		parent, signing := template, k
		if i > 0 {
			parent, signing = certs[len(certs)-1], key
		}
		if i == 4 {
			template.Subject = pkix.Name{}
			template.KeyUsage = x509.KeyUsageDigitalSignature
			template.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			template.IPAddresses = []net.IP{net.ParseIP("203.0.113.8")}
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, pub, signing)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		certs, key = append(certs, c), k
	}
	certPEM := func(c *x509.Certificate) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	var bundle []byte
	for i := len(certs) - 1; i > 0; i-- {
		bundle = append(bundle, certPEM(certs[i])...)
	}
	root := certPEM(certs[0])
	gen := publicRouteGeneration{StockID: digest("stock"), NetworkID: digest("network"), ControllerUUID: controller, Namespace: "net:[123]", NamespaceDev: 1, NamespaceInode: 123,
		BootID: "11111111-1111-4111-8111-111111111111", PassthroughGeneration: digest("pass"), PIDs: [3]int{10, 20, 30}, Starts: [3]uint64{1, 2, 3}}
	e := publicRouteEvidence{Version: "managed-stock-route-evidence/v1", Role: "webhook", Generation: gen, URL: "https://203.0.113.8/webhooks",
		LeafSHA256: evidenceDigest(certs[4].Raw), EndpointReached: true, AdminSurfaceExcluded: true, HMACOnly: true, ObservedAt: now.Add(-2 * time.Minute)}
	r := publicRouteReview{Version: "managed-stock-controller-urls-review/v1", Generation: gen, MetadataURL: "https://private.example.test/api/v1/metadata",
		CallbackURL: "https://private.example.test/api/v1/callbacks", WebhookURL: e.URL, AgentURL: "https://127.0.0.1:9998", ProtectedRunnerAgentUnused: true,
		CABundleSHA256: evidenceDigest(root), RouteLeafSHA256: map[string]string{"metadata": digest("metadata"), "callback": digest("callback"), "webhook": e.LeafSHA256},
		ReachabilityEvidenceSHA256:    map[string]string{"metadata": digest("metadata evidence"), "callback": digest("callback evidence")},
		FreshEmptyStockEvidenceSHA256: digest("empty fixture"), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	f := publicWebhookFixture{review: r, observed: e, done: now.Add(-time.Second), planID: plan, lineage: lineage, controller: controller, reviewer: reviewer,
		chain: PostTerminalPublicWebhookChain{OriginalBundle: bundle, Root: root, OriginalRouteCABundle: root,
			SourceHost: "physical-fixture", SourceCertificatePath: "/fixture/public-webhook.pem", SystemTrustRootPath: "/usr/share/ca-certificates/fixture-test-only.crt",
			PreviousConfigSHA256: digest("old"), InstalledConfigSHA256: digest("next")}}
	f.sealHistory()
	return f
}
func (f *publicWebhookFixture) sealHistory() {
	// A real native receipt's digest is bound by the writer exclusion
	// release. This synthetic projection models only the authenticated
	// fields consumed by this validator and never claims site evidence.
	f.chain.OriginalWebhookEvidence, _ = json.MarshalIndent(f.observed, "", "  ")
	f.review.ReachabilityEvidenceSHA256["webhook"] = evidenceDigest(f.chain.OriginalWebhookEvidence)
	f.chain.OriginalRouteReview, _ = json.Marshal(f.review)
	f.chain.OriginalRouteSignature = ed25519.Sign(f.reviewer, f.chain.OriginalRouteReview)
	f.chain.OriginalSuccessorReceipt, _ = json.Marshal(map[string]any{
		"Observation": map[string]any{"PlanSHA256": f.planID, "Original": map[string]any{
			"LineageID": f.lineage, "generation": f.review.Generation, "initial_review_sha256": evidenceDigest(f.chain.OriginalRouteReview)}},
		"CompletedAt": f.done})
}
func (f publicWebhookFixture) release(lock GatewaySuccessorExclusion, released time.Time) GatewaySuccessorExclusionReleaseRecord {
	raw := GatewaySuccessorExclusionRelease{
		LockID: lock.LockID, PlanSHA256: lock.PlanSHA256, LineageID: lock.LineageID, AuthorityID: lock.AuthorityID,
		ControllerID: lock.ControllerID, QualificationID: lock.QualificationID, OperationID: evidenceDigest([]byte("release")),
		Outcome: "completed", EvidenceSHA256: evidenceDigest([]byte("terminal evidence")), ReceiptSHA256: evidenceDigest(f.chain.OriginalSuccessorReceipt),
		Generation: lock.Generation, AcquisitionSequence: lock.AuditSequence, IssuedAt: released,
	}
	return GatewaySuccessorExclusionReleaseRecord{GatewaySuccessorExclusionRelease: raw, Signature: hex.EncodeToString(ed25519.Sign(f.reviewer, GatewaySuccessorExclusionReleaseSigningBytes(raw))), ReleasedAt: released, AuditSequence: lock.AuditSequence + 1}
}
func (f publicWebhookFixture) write(t *testing.T, dir string) (PublicWebhookChainInput, RenewalCertificate) {
	t.Helper()
	write := func(name string, raw []byte) string {
		path := filepath.Join(dir, name)
		if e := os.WriteFile(path, raw, 0600); e != nil {
			t.Fatal(e)
		}
		return path
	}
	in := PublicWebhookChainInput{
		OriginalSuccessorReceipt: write("public-receipt.json", f.chain.OriginalSuccessorReceipt),
		OriginalRouteReview:      write("public-review.json", f.chain.OriginalRouteReview),
		OriginalRouteSignature:   write("public-review.sig", f.chain.OriginalRouteSignature),
		OriginalWebhookEvidence:  write("public-evidence.json", f.chain.OriginalWebhookEvidence),
		OriginalRouteCABundle:    write("public-original-ca.pem", f.chain.OriginalRouteCABundle),
		OriginalRouteCertificate: write("public-original-cert.pem", f.chain.OriginalBundle),
		SourceHost:               f.chain.SourceHost, SourceCertificatePath: f.chain.SourceCertificatePath, SystemTrustRootPath: f.chain.SystemTrustRootPath,
	}
	cert := RenewalCertificate{Role: PublicWebhookRenewalRole, Previous: write("public-prev.pem", f.chain.OriginalBundle), Installed: write("public-next.pem", f.chain.OriginalBundle),
		PreviousCA: write("public-root-prev.pem", f.chain.Root), InstalledCA: write("public-root-next.pem", f.chain.Root)}
	return in, cert
}

func TestPostTerminalPublicWebhookChainBoundToHistoricalRelease(t *testing.T) {
	now := time.Now().UTC()
	digest := func(s string) string { return evidenceDigest([]byte(s)) }
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	f := publicWebhookTestFixture(t, "22222222-2222-4222-8222-222222222222", digest("lineage"), digest("plan"), key, now)
	lock := GatewaySuccessorExclusion{GatewaySuccessorExclusionRequest: GatewaySuccessorExclusionRequest{
		OperationID: digest("lock operation"), PlanSHA256: f.planID, LineageID: f.lineage, ControllerID: f.controller, AuthorityID: digest("old authority"),
		QualificationID: digest("qualification"), ActivationSHA256: digest("activation"), PauseOperationSHA256: digest("pause"),
		ReviewKeySHA256: GatewaySuccessorReviewKeySHA256(pub), Generation: 1, PauseOperationSequence: 2, HeldUntil: now.Add(-time.Second)},
		LockID: digest("lock"), ReviewPublicKey: hex.EncodeToString(pub), AcquiredAt: now.Add(-time.Minute), AuditSequence: 3}
	released := f.release(lock, now)
	floor := now.Add(48 * time.Hour)
	p := DIRRenewalPlan{PostTerminal: &ProspectivePilotProof{GatewaySuccessorExclusion: &lock, GatewaySuccessorExclusionRelease: &released, LineageID: f.lineage, ControllerID: f.controller},
		PostTerminalValidThrough: &floor, PostTerminalPublicWebhookChain: &f.chain, PostTerminalTrustPins: []PostTerminalTrustPin{{PublicCertificate: f.chain.SourceCertificatePath,
			PreviousConfigSHA256: f.chain.PreviousConfigSHA256, InstalledConfigSHA256: f.chain.InstalledConfigSHA256}}}
	pin, ok := f.chain.pin(p, now)
	if !ok {
		t.Fatal("valid full chain rejected")
	}
	p.Pins = []RenewalPin{pin}
	p.PostTerminalRoleSources = []PostTerminalRoleSource{{Role: PublicWebhookRenewalRole, Kind: "leaf", Source: f.chain.SourceHost, SnapshotAlias: "external-trust/upstream-stock-ingress",
		ConfigField: "/PublicCertificate", ConfigSHA256: f.chain.PreviousConfigSHA256, CertificatePath: f.chain.SourceCertificatePath, PreviousDER: pin.Previous}}
	if !p.validPublicWebhookChain(now) || !p.validPostTerminalRoleSources() {
		t.Fatal("typed public proof rejected")
	}
	host, _, peers, e := p.PublicWebhookTLSMaterial(now)
	if e != nil || host != "203.0.113.8" || len(peers) != 4 {
		t.Fatal("wrong validated TLS material", e)
	}
	in, cert := f.write(t, t.TempDir())
	if _, err := cert.inspect(now, true); err == nil {
		t.Fatal("private direct-leaf parser accepted public fullchain")
	}
	oldCfg, nextCfg := filepath.Join(t.TempDir(), "old"), filepath.Join(t.TempDir(), "next")
	b, _ := json.Marshal(map[string]any{"PublicCertificate": f.chain.SourceCertificatePath, "Pending": true})
	if e := os.WriteFile(oldCfg, b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(nextCfg, b, 0600); e != nil {
		t.Fatal(e)
	}
	req := DIRRenewalRequest{PostTerminal: p.PostTerminal, PostTerminalPublicWebhook: &in, PostTerminalTrustAnchors: []PostTerminalTrustAnchor{{PreviousConfig: oldCfg, InstalledConfig: nextCfg}}}
	if got, _, e := inspectPublicWebhook(req, p, cert, now); e != nil || got != pin {
		t.Fatal("native actual byte inspection failed", e)
	}
	badRequest := req
	badRequest.PostTerminalPublicWebhook = nil
	if _, _, e := inspectPublicWebhook(badRequest, p, cert, now); e == nil {
		t.Fatal("missing public proof accepted")
	}
	q := p
	q.PostTerminalPublicWebhookChain = nil
	if q.validPublicWebhookChain(now) {
		t.Fatal("omitted public proof accepted")
	}
	q = p
	q.PostTerminalRoleSources = nil
	if q.validPostTerminalRoleSources() {
		t.Fatal("missing physical source accepted")
	}
	q = p
	q.PostTerminalRoleSources = append([]PostTerminalRoleSource{}, p.PostTerminalRoleSources...)
	q.PostTerminalRoleSources[0].ConfigField = "/PrivateCertificate"
	if q.validPostTerminalRoleSources() {
		t.Fatal("wrong certificate field accepted")
	}
	q = p
	q.PostTerminalTrustPins = append([]PostTerminalTrustPin{}, p.PostTerminalTrustPins...)
	q.PostTerminalTrustPins[0].PublicCertificate = "/fixture/other-public.pem"
	if q.validPublicWebhookChain(now) {
		t.Fatal("substituted public path accepted")
	}

	for name, alter := range map[string]func(*PostTerminalPublicWebhookChain){
		"historical terminal receipt": func(r *PostTerminalPublicWebhookChain) {
			r.OriginalSuccessorReceipt = append([]byte{}, r.OriginalSuccessorReceipt...)
			r.OriginalSuccessorReceipt = append(r.OriginalSuccessorReceipt, ' ')
		},
		"original review signature": func(r *PostTerminalPublicWebhookChain) {
			r.OriginalRouteSignature = make([]byte, ed25519.SignatureSize)
		},
		"original evidence": func(r *PostTerminalPublicWebhookChain) { r.OriginalWebhookEvidence = []byte("{}") },
		"root substitution": func(r *PostTerminalPublicWebhookChain) { r.Root = r.OriginalBundle },
		"chain omission": func(r *PostTerminalPublicWebhookChain) {
			block, _ := pem.Decode(r.OriginalBundle)
			r.OriginalBundle = pem.EncodeToMemory(block)
		},
		"bundle change": func(r *PostTerminalPublicWebhookChain) {
			_, tail := pem.Decode(r.OriginalBundle)
			r.OriginalBundle = tail
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := f.chain
			alter(&r)
			if _, ok := r.pin(p, now); ok {
				t.Fatal("tampered evidence accepted")
			}
		})
	}
	alternate := f
	alternate.review.MetadataURL = "https://different.example.test/api/v1/metadata"
	alternate.sealHistory()
	if _, ok := alternate.chain.pin(p, now); ok {
		t.Fatal("alternate signed review was not pinned to terminal receipt")
	}
	// Even a freshly signed synthetic history cannot override SAN checks.
	f.review.WebhookURL = "https://203.0.113.9/webhooks"
	f.observed.URL = f.review.WebhookURL
	f.sealHistory()
	badRelease := f.release(lock, now)
	p2 := p
	old := *p.PostTerminal
	old.GatewaySuccessorExclusionRelease = &badRelease
	p2.PostTerminal = &old
	if _, ok := f.chain.pin(p2, now); ok {
		t.Fatal("wrong IP SAN accepted")
	}
	past := now.Add(20 * 24 * time.Hour)
	p.PostTerminalValidThrough = &past
	// Time limit independent of the invalid substitution above.
	if _, ok := p.PostTerminalPublicWebhookChain.pin(p, now); ok {
		t.Fatal("expired horizon accepted")
	}
}
