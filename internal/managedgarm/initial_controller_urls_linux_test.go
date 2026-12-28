package managedgarm

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"testing"
	"time"
)

func initialURLReviewFixture(t *testing.T) (initialControllerURLReview, []byte, map[string][]byte, map[string][]byte, InitialControllerURLCommissioning, []byte, []byte, []byte) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "review-fixture-ca"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	rootDER, err := x509.CreateCertificate(rand.Reader, root, root, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rootDER})
	r := initialControllerURLReview{Version: initialControllerURLReviewVersion, Generation: initialControllerURLGeneration{StockID: strings.Repeat("a", 64), ControllerUUID: "22222222-2222-4222-8222-222222222222", Namespace: "net:[123]", NetworkID: strings.Repeat("b", 64), BootID: "11111111-1111-4111-8111-111111111111", PassthroughGeneration: strings.Repeat("e", 64), NamespaceInode: 123, NamespaceDev: 7, PIDs: [3]int{101, 102, 103}, Starts: [3]uint64{1, 2, 3}}, MetadataURL: "https://runner.example.test/api/v1/metadata", CallbackURL: "https://runner.example.test/api/v1/callbacks", WebhookURL: "https://hooks.example.test/webhooks", AgentURL: initialStockLocalAgentURL, ProtectedRunnerAgentUnused: true, CABundleSHA256: hashBytes(ca), RouteLeafSHA256: map[string]string{}, ReachabilityEvidenceSHA256: map[string]string{}, FreshEmptyStockEvidenceSHA256: strings.Repeat("c", 64), IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
	certs := map[string][]byte{}
	evidence := map[string][]byte{}
	for i, role := range []string{"metadata", "callback", "webhook"} {
		name := "runner.example.test"
		if role == "webhook" {
			name = "hooks.example.test"
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: name}, DNSNames: []string{name}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.CreateCertificate(rand.Reader, leaf, parsed, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		certs[role] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
		r.RouteLeafSHA256[role] = hashBytes(der)
		route := r.MetadataURL
		if role == "callback" {
			route = r.CallbackURL
		} else if role == "webhook" {
			route = r.WebhookURL
		}
		e := initialControllerURLRouteEvidence{Version: "managed-stock-route-evidence/v1", Role: role, Generation: r.Generation, URL: route, LeafSHA256: r.RouteLeafSHA256[role], EndpointReached: true, AdminSurfaceExcluded: true, PrivateOnly: role != "webhook", HMACOnly: role == "webhook", ObservedAt: r.IssuedAt}
		proof, _ := json.Marshal(e)
		evidence[role] = proof
		r.ReachabilityEvidenceSHA256[role] = hashBytes(proof)
	}
	proof := initialFreshProofFixture(r.Generation)
	proofDigest, err := initialFreshProofDigest(proof)
	if err != nil {
		t.Fatal(err)
	}
	r.FreshEmptyStockEvidenceSHA256 = proofDigest
	raw, _ := json.Marshal(r)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemPub := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	sig := ed25519.Sign(priv, raw)
	p := InitialControllerURLCommissioning{ReviewSHA256: hashBytes(raw), ReviewerSPKISHA256: hashBytes(spki)}
	return r, ca, certs, evidence, p, raw, pemPub, sig
}
func TestInitialControllerURLReviewPinsSignerAndActualCertificateChains(t *testing.T) {
	r, ca, certs, evidence, p, raw, pub, sig := initialURLReviewFixture(t)
	if _, _, err := initialURLReviewMaterial(raw, pub, sig, ca, certs, evidence, p, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	sig[0] ^= 1
	if _, _, err := initialURLReviewMaterial(raw, pub, sig, ca, certs, evidence, p, time.Now().UTC()); err == nil {
		t.Fatal("tampered review signature accepted")
	}
	sig[0] ^= 1
	certs["webhook"] = certs["callback"]
	if _, _, err := initialURLReviewMaterial(raw, pub, sig, ca, certs, evidence, p, time.Now().UTC()); err == nil {
		t.Fatal("mismatched endpoint certificate accepted")
	}
	if validInitialControllerURLReview(r, r.ExpiresAt) {
		t.Fatal("expired review accepted")
	}
	r.AgentURL = "https://hooks.example.test/agent"
	if validInitialControllerURLReview(r, time.Now().UTC()) {
		t.Fatal("unqualified external agent route accepted")
	}
	for _, raw := range []string{"http://a.example.test/webhooks", "https://127.0.0.1/webhooks", "https://evil..example.test/webhooks", "https://x.example.test/webhooks?x=y", "https://x.example.test:0443/webhooks", "https://x.example.test/webhooks/", "https://x.example.test:/webhooks", "https://127.1/webhooks"} {
		if validInitialHTTPSRoute(raw, "/webhooks") {
			t.Fatal("unsafe route accepted", raw)
		}
	}
}
func TestInitialControllerURLProtocolOneShotAfterUncertainWrite(t *testing.T) {
	for _, lost := range []bool{true, false} {
		t.Run(map[bool]string{true: "lost", false: "success"}[lost], func(t *testing.T) {
			r, ca, _, _, p, _, _, _ := initialURLReviewFixture(t)
			files := bootstrapFixture(t)
			intent := initialControllerURLIntent{Version: "managed-initial-stock-controller-urls/v1", ReviewSHA256: p.ReviewSHA256, ReviewerSPKISHA256: p.ReviewerSPKISHA256, Review: r}
			state := initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID, ControllerWebhookURL: r.Generation.ControllerUUID}
			writes := 0
			read := func() (initialControllerURLState, error) { return state, nil }
			observe := func() (initialControllerURLGeneration, error) { return r.Generation, nil }
			prove := func() (initialFreshStockProof, error) {
				proof := initialFreshProofFixture(r.Generation)
				if writes > 0 {
					proof.ControllerURLState = initialStockDBURLState{MetadataURL: r.MetadataURL, CallbackURL: r.CallbackURL, WebhookURL: r.WebhookURL, AgentURL: r.AgentURL, CABundleBytes: int64(len(ca)), CABundleSHA256: hashBytes(ca)}
				}
				return proof, nil
			}
			post := func() error { return nil }
			write := func() (initialControllerURLState, error) {
				writes++
				state = initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID, MetadataURL: r.MetadataURL, CallbackURL: r.CallbackURL, WebhookURL: r.WebhookURL, ControllerWebhookURL: r.WebhookURL + "/" + r.Generation.ControllerUUID, AgentURL: r.AgentURL, CABundle: ca}
				if lost {
					return initialControllerURLState{}, errors.New("lost acknowledgement")
				}
				return state, nil
			}
			err := runInitialControllerURLFileProtocol(context.Background(), files, intent, ca, read, write, observe, prove, post)
			if (err != nil) != lost || writes != 1 {
				t.Fatal(err, writes)
			}
			if _, err := files.root.Stat("initial-controller-urls-complete.json"); lost != os.IsNotExist(err) {
				t.Fatal("incorrect receipt", err)
			}
			// Even a later blank read cannot authorize a second write from this intent.
			state = initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID, ControllerWebhookURL: r.Generation.ControllerUUID}
			if runInitialControllerURLFileProtocol(context.Background(), files, intent, ca, read, write, observe, prove, post) == nil || writes != 1 {
				t.Fatal("replayed controller update")
			}
		})
	}
}

func initialFreshProofFixture(g initialControllerURLGeneration) initialFreshStockProof {
	counts := map[string]int64{}
	for _, name := range initialFreshStockTables {
		counts[name] = 0
	}
	return initialFreshStockProof{Version: initialFreshStockProofVersion, Generation: g, ControllerUUID: g.ControllerUUID, StockDatabase: initialStockFileIdentity{Device: 1, Inode: 2}, Counts: counts, ProviderEmptyBaseSHA256: strings.Repeat("f", 64), ControllerURLState: initialStockDBURLState{CABundleSHA256: hashBytes(nil)}, ControllerInvariant: initialStockControllerInvariant{RowID: "11111111-1111-4111-8111-111111111111", CreatedAt: "fixture", GARMAgentReleasesURL: initialStockDefaultReleasesURL, MinimumJobAgeBackoff: 30, CachedReleaseSHA256: hashBytes(nil)}, StockConfiguration: map[string]initialStockFileIdentity{"garm.toml": {Device: 1, Inode: 3}, "api-cert.pem": {Device: 1, Inode: 4}, "api-key.pem": {Device: 1, Inode: 5}}}
}
func TestInitialControllerURLProofMismatchBeforeIntentAndImmediatelyBeforePut(t *testing.T) {
	for _, driftAt := range []int{1, 2} {
		t.Run(fmt.Sprint(driftAt), func(t *testing.T) {
			r, ca, _, _, p, _, _, _ := initialURLReviewFixture(t)
			files := bootstrapFixture(t)
			intent := initialControllerURLIntent{Version: "managed-initial-stock-controller-urls/v1", ReviewSHA256: p.ReviewSHA256, ReviewerSPKISHA256: p.ReviewerSPKISHA256, Review: r}
			calls, writes := 0, 0
			prove := func() (initialFreshStockProof, error) {
				calls++
				proof := initialFreshProofFixture(r.Generation)
				if calls == driftAt {
					proof.StockDatabase.Inode++
				}
				return proof, nil
			}
			read := func() (initialControllerURLState, error) {
				return initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID}, nil
			}
			write := func() (initialControllerURLState, error) { writes++; return initialControllerURLState{}, nil }
			observe := func() (initialControllerURLGeneration, error) { return r.Generation, nil }
			post := func() error { return nil }
			if runInitialControllerURLFileProtocol(context.Background(), files, intent, ca, read, write, observe, prove, post) == nil || writes != 0 {
				t.Fatal("wrong fresh proof dispatched update")
			}
			_, err := files.root.Stat("initial-controller-urls-intent.json")
			if driftAt == 1 && !os.IsNotExist(err) || driftAt == 2 && err != nil {
				t.Fatal("incorrect durable intent boundary", err)
			}
		})
	}
}

func TestInitialControllerURLExpiryImmediatelyBeforePut(t *testing.T) {
	r, ca, _, _, p, _, _, _ := initialURLReviewFixture(t)
	r.ExpiresAt = time.Now().UTC().Add(50 * time.Millisecond)
	files := bootstrapFixture(t)
	intent := initialControllerURLIntent{Version: "managed-initial-stock-controller-urls/v1", ReviewSHA256: p.ReviewSHA256, ReviewerSPKISHA256: p.ReviewerSPKISHA256, Review: r}
	calls, writes := 0, 0
	prove := func() (initialFreshStockProof, error) {
		calls++
		if calls == 2 {
			time.Sleep(60 * time.Millisecond)
		}
		return initialFreshProofFixture(r.Generation), nil
	}
	read := func() (initialControllerURLState, error) {
		return initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID}, nil
	}
	write := func() (initialControllerURLState, error) { writes++; return initialControllerURLState{}, nil }
	observe := func() (initialControllerURLGeneration, error) { return r.Generation, nil }
	post := func() error { return nil }
	if runInitialControllerURLFileProtocol(context.Background(), files, intent, ca, read, write, observe, prove, post) == nil || writes != 0 {
		t.Fatal("expired review dispatched update")
	}
}
func TestInitialCurrentControllerRouteWitnessRejectsStaleGenerationAndWrongLeaf(t *testing.T) {
	r, _, _, _, p, _, _, _ := initialURLReviewFixture(t)
	now := time.Now().UTC()
	g := r.Generation
	g.PIDs[0]++
	g.Starts[0]++
	g.PassthroughGeneration = strings.Repeat("f", 64)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})
	intent := initialControllerURLIntent{ReviewSHA256: p.ReviewSHA256, ReviewerSPKISHA256: hashBytes(spki), Review: r}
	current := initialCurrentControllerRouteReview{Version: "managed-stock-current-route-review/v1", Generation: g, InitialReviewSHA256: intent.ReviewSHA256, RouteEvidenceSHA256: map[string]string{}, IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	evidence := map[string][]byte{}
	for role, route := range map[string]string{"metadata": r.MetadataURL, "callback": r.CallbackURL, "webhook": r.WebhookURL} {
		e := initialControllerURLRouteEvidence{Version: "managed-stock-route-evidence/v1", Role: role, Generation: g, URL: route, LeafSHA256: r.RouteLeafSHA256[role], EndpointReached: true, AdminSurfaceExcluded: true, PrivateOnly: role != "webhook", HMACOnly: role == "webhook", ObservedAt: current.IssuedAt}
		raw, _ := json.Marshal(e)
		evidence[role] = raw
		current.RouteEvidenceSHA256[role] = hashBytes(raw)
	}
	raw, _ := json.Marshal(current)
	sig := ed25519.Sign(priv, raw)
	if verifyCurrentInitialRouteMaterial(raw, pubPEM, sig, evidence, intent, r, g, now) != nil {
		t.Fatal("fresh witness refused")
	}
	if verifyCurrentInitialRouteMaterial(raw, pubPEM, sig, evidence, intent, r, r.Generation, now) == nil {
		t.Fatal("stale generation accepted")
	}
	if verifyCurrentInitialRouteMaterial(raw, pubPEM, sig, evidence, intent, r, g, current.ExpiresAt) == nil {
		t.Fatal("expired witness accepted")
	}
	var e initialControllerURLRouteEvidence
	if json.Unmarshal(evidence["webhook"], &e) != nil {
		t.Fatal("fixture")
	}
	e.HMACOnly = false
	bad, _ := json.Marshal(e)
	evidence["webhook"] = bad
	current.RouteEvidenceSHA256["webhook"] = hashBytes(bad)
	raw, _ = json.Marshal(current)
	sig = ed25519.Sign(priv, raw)
	if verifyCurrentInitialRouteMaterial(raw, pubPEM, sig, evidence, intent, r, g, now) == nil {
		t.Fatal("non-HMAC webhook accepted even when signed")
	}
}

func TestCurrentControllerGeneration(t *testing.T) {
	r, ca, _, _, p, _, _, _ := initialURLReviewFixture(t)
	next := r.Generation
	next.PIDs[0]++
	next.PassthroughGeneration = strings.Repeat("f", 64)
	observe := func(string) (initialControllerURLGeneration, error) { return next, nil }
	state := initialControllerURLState{ControllerUUID: r.Generation.ControllerUUID}
	read := func() (initialControllerURLState, error) { return state, nil }
	if _, _, err := commissionedControllerGeneration(bootstrapFixture(t), Specification{}, false, observe, read); err == nil {
		t.Fatal("uncommissioned")
	}
	if _, err := checkCommissionedController(r, ca, false, observe, read); err == nil {
		t.Fatal("blank")
	}
	state = initialControllerURLState{ControllerUUID: next.ControllerUUID, MetadataURL: r.MetadataURL, CallbackURL: r.CallbackURL, WebhookURL: r.WebhookURL, ControllerWebhookURL: r.WebhookURL + "/" + next.ControllerUUID, AgentURL: r.AgentURL, CABundle: ca}
	after, err := checkCommissionedController(r, ca, false, observe, read)
	if err != nil || after != next {
		t.Fatal(err)
	}
	stock := initialStockZeroObservation{StockID: next.StockID, ControllerUUID: next.ControllerUUID, Namespace: next.Namespace, ContainerPIDs: next.PIDs, ContainerStarts: next.Starts, BootID: next.BootID, PassthroughGeneration: next.PassthroughGeneration, NamespaceDev: next.NamespaceDev, NamespaceInode: next.NamespaceInode}
	intent := initialControllerURLIntent{Review: r, ReviewSHA256: p.ReviewSHA256}
	raw, err := currentControllerReport(intent, after, stock)
	var report initialCurrentControllerRouteReview
	if err != nil || json.Unmarshal(raw, &report) != nil || report.Generation != next || report.InitialReviewSHA256 != p.ReviewSHA256 {
		t.Fatal("wrong successor report")
	}
	stock.ContainerStarts[1]++
	if _, err := currentControllerReport(intent, after, stock); err == nil {
		t.Fatal("wrong transition")
	}
	if _, err := checkCommissionedController(r, ca, false, observe, func() (initialControllerURLState, error) { next.Starts[1]++; return state, nil }); err == nil {
		t.Fatal("generation changed during read")
	}
	state.CallbackURL = ""
	if _, err := checkCommissionedController(r, ca, false, observe, read); err == nil {
		t.Fatal("route drift")
	}
}

func TestOfflineRouteReviewer(t *testing.T) {
	r, ca, certs, evidence, _, _, _, _ := initialURLReviewFixture(t)
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	report, _ := json.Marshal(map[string]any{"generation": r.Generation, "fresh_empty_stock_evidence_sha256": r.FreshEmptyStockEvidenceSHA256, "fresh_stock_proof": initialFreshProofFixture(r.Generation)})
	raw, sig, _, err := SignOfflineRouteReview(key, report, evidence, certs, ca, nil, nil)
	if err != nil || !ed25519.Verify(pub, raw, sig) {
		t.Fatal("initial review", err)
	}
	next := r.Generation
	next.Starts[0]++
	next.PassthroughGeneration = strings.Repeat("7", 64)
	current, _ := json.Marshal(map[string]any{"generation": next, "initial_review_sha256": hashBytes(raw)})
	sign := func() ([]byte, []byte, []byte, error) {
		return SignOfflineRouteReview(key, current, evidence, nil, nil, raw, sig)
	}
	if _, _, _, err := sign(); err == nil {
		t.Fatal("signed old observations")
	}
	for role, b := range evidence {
		var e initialControllerURLRouteEvidence
		if err := json.Unmarshal(b, &e); err != nil {
			t.Fatal(err)
		}
		e.Generation = next
		evidence[role], _ = json.Marshal(e)
	}
	updated, detached, _, err := sign()
	if err != nil || !ed25519.Verify(pub, updated, detached) {
		t.Fatal("current review", err)
	}
	sig[0] ^= 1
	if _, _, _, err := sign(); err == nil {
		t.Fatal("accepted altered original signature")
	}
}
