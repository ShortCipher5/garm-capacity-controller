package managedgarm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// SignOfflineRouteReview is for the isolated reviewer binary only. It never
// contacts stock or generates evidence. Validate with the supervisor's actual
// decoders before returning any signed bytes.
func SignOfflineRouteReview(key ed25519.PrivateKey, report []byte, evidence, certs map[string][]byte, ca, original, signature []byte) (raw, sig, public []byte, err error) {
	if len(key) != ed25519.PrivateKeySize || len(evidence) != 3 {
		return nil, nil, nil, ErrBoundary
	}
	der, err := x509.MarshalPKIXPublicKey(key.Public())
	if err != nil {
		return nil, nil, nil, ErrBoundary
	}
	public = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	now := time.Now().UTC()
	hashes := map[string]string{}
	leaves := map[string]string{}
	routes := map[string]string{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		var e initialControllerURLRouteEvidence
		if gatewayrpc.Decode(bytes.NewReader(evidence[role]), &e) != nil || e.Role != role || e.PrivateOnly != (role != "webhook") {
			return nil, nil, nil, ErrBoundary
		}
		hashes[role] = hashBytes(evidence[role])
		leaves[role] = e.LeafSHA256
		routes[role] = e.URL
	}
	if original == nil {
		var obs struct {
			Generation initialControllerURLGeneration `json:"generation"`
			Digest     string                         `json:"fresh_empty_stock_evidence_sha256"`
			Proof      initialFreshStockProof         `json:"fresh_stock_proof"`
		}
		if gatewayrpc.Decode(bytes.NewReader(report), &obs) != nil || obs.Generation != obs.Proof.Generation || !obs.Proof.ControllerURLState.blank() {
			return nil, nil, nil, ErrBoundary
		}
		d, err := initialFreshProofDigest(obs.Proof)
		if err != nil || d != obs.Digest {
			return nil, nil, nil, ErrBoundary
		}
		review := initialControllerURLReview{Version: initialControllerURLReviewVersion, Generation: obs.Generation, MetadataURL: routes["metadata"], CallbackURL: routes["callback"], WebhookURL: routes["webhook"], AgentURL: initialStockLocalAgentURL, ProtectedRunnerAgentUnused: true, CABundleSHA256: hashBytes(ca), RouteLeafSHA256: leaves, ReachabilityEvidenceSHA256: hashes, FreshEmptyStockEvidenceSHA256: d, IssuedAt: now, ExpiresAt: now.Add(24 * time.Hour)}
		raw, err = json.Marshal(review)
		if err != nil {
			return nil, nil, nil, ErrBoundary
		}
		sig = ed25519.Sign(key, raw)
		pins := InitialControllerURLCommissioning{ReviewSHA256: hashBytes(raw), ReviewerSPKISHA256: hashBytes(der)}
		if _, _, err := initialURLReviewMaterial(raw, public, sig, ca, certs, evidence, pins, now); err != nil {
			return nil, nil, nil, ErrBoundary
		}
		return raw, sig, public, nil
	}
	var obs struct {
		Generation initialControllerURLGeneration `json:"generation"`
		Initial    string                         `json:"initial_review_sha256"`
	}
	var old initialControllerURLReview
	if gatewayrpc.Decode(bytes.NewReader(report), &obs) != nil || obs.Initial != hashBytes(original) || !ed25519.Verify(key.Public().(ed25519.PublicKey), original, signature) || gatewayrpc.Decode(bytes.NewReader(original), &old) != nil || !validInitialControllerURLReview(old, old.IssuedAt) || old.IssuedAt.After(now) || obs.Generation == old.Generation || obs.Generation.StockID != old.Generation.StockID || obs.Generation.NetworkID != old.Generation.NetworkID || obs.Generation.ControllerUUID != old.Generation.ControllerUUID {
		return nil, nil, nil, ErrBoundary
	}
	check := old
	check.Generation = obs.Generation
	if !validInitialControllerURLReview(check, old.IssuedAt) {
		return nil, nil, nil, ErrBoundary
	}
	current := initialCurrentControllerRouteReview{Version: "managed-stock-current-route-review/v1", Generation: obs.Generation, InitialReviewSHA256: obs.Initial, RouteEvidenceSHA256: hashes, IssuedAt: now, ExpiresAt: now.Add(15 * time.Minute)}
	raw, err = json.Marshal(current)
	if err != nil {
		return nil, nil, nil, ErrBoundary
	}
	sig = ed25519.Sign(key, raw)
	intent := initialControllerURLIntent{ReviewSHA256: obs.Initial, ReviewerSPKISHA256: hashBytes(der)}
	if verifyCurrentInitialRouteMaterial(raw, public, sig, evidence, intent, old, obs.Generation, now) != nil {
		return nil, nil, nil, ErrBoundary
	}
	return raw, sig, public, nil
}
