// Command signroutes belongs only on the isolated authority workstation.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func main() {
	if len(os.Args) != 4 || (os.Args[1] != "initial" && os.Args[1] != "current" && os.Args[1] != "enrolled" && os.Args[1] != "gateway-successor" && os.Args[1] != "gateway-successor-exclusion" && os.Args[1] != "gateway-successor-abort" && os.Args[1] != "gateway-successor-release" && os.Args[1] != "gateway-successor-recovery" && os.Args[1] != "post-terminal-renewal-reviewer" && os.Args[1] != "post-terminal-renewal-fence" && os.Args[1] != "post-terminal-renewal-offline-approval" && os.Args[1] != "post-terminal-renewal-offline-reviewer" && os.Args[1] != "post-terminal-upstream-observer" && os.Args[1] != "post-terminal-held-gateway-review" && !continuationSignerMode(os.Args[1])) {
		fmt.Fprintln(os.Stderr, "usage: signroutes initial|current|enrolled|gateway-successor|gateway-successor-exclusion|gateway-successor-abort|gateway-successor-release|gateway-successor-recovery|post-terminal-renewal-reviewer|post-terminal-renewal-fence|post-terminal-renewal-offline-approval|post-terminal-renewal-offline-reviewer|post-terminal-upstream-observer|post-terminal-held-gateway-review|post-terminal-continuation-review|post-terminal-continuation-approval|post-terminal-continuation-witness private-key.pem observation.json")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		if errors.Is(err, admission.ErrPostTerminalSigningWindow) {
			fmt.Fprintln(os.Stderr, err)
		} else {
			fmt.Fprintln(os.Stderr, "route review failed; check private inputs, evidence and output paths")
		}
		os.Exit(1)
	}
}
func continuationSignerMode(mode string) bool {
	switch mode {
	case "post-terminal-continuation-review", "post-terminal-continuation-approval", "post-terminal-continuation-witness":
		return true
	default:
		return false
	}
}
func write(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
func run(mode, keyPath, reportPath string) error {
	current := mode != "initial"
	b, err := securefiles.Read(keyPath, 4096)
	if err != nil {
		return err
	}
	defer clear(b)
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return managedgarm.ErrBoundary
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return managedgarm.ErrBoundary
	}
	defer clear(key)
	reportLimit := int64(1 << 20)
	if mode == "post-terminal-renewal-reviewer" || mode == "post-terminal-renewal-fence" || mode == "post-terminal-upstream-observer" || mode == "post-terminal-renewal-offline-approval" || continuationSignerMode(mode) {
		reportLimit = admission.PostTerminalProofMaxBytes
	}
	report, err := securefiles.Read(reportPath, reportLimit)
	if err != nil {
		return err
	}
	if continuationSignerMode(mode) {
		// Each continuation role uses the exact original immutable plan. The
		// refreshed held-gateway review lives only in continuation evidence.
		planRaw, e := securefiles.Read("post-terminal-renewal-plan.json", admission.PostTerminalProofMaxBytes)
		if e != nil {
			return e
		}
		return signPostTerminalContinuation(mode, key, planRaw, report)
	}
	if mode == "post-terminal-renewal-offline-approval" {
		// This input is the actual complete native plan, not a caller's
		// requested digest or a remotely supplied live witness.
		var p admission.DIRRenewalPlan
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(report), &p, admission.PostTerminalProofMaxBytes) != nil {
			return managedgarm.ErrBoundary
		}
		approval, e := admission.NewPostTerminalOfflineApproval(p, key, time.Now().UTC())
		if errors.Is(e, admission.ErrPostTerminalSigningWindow) {
			return e
		}
		if e != nil {
			return managedgarm.ErrBoundary
		}
		raw, e := json.Marshal(approval)
		if e != nil {
			return managedgarm.ErrBoundary
		}
		return write("post-terminal-renewal-owner-approval.json", raw)
	}
	if mode == "post-terminal-renewal-reviewer" || mode == "post-terminal-renewal-fence" || mode == "post-terminal-renewal-offline-reviewer" {
		planRaw, e := securefiles.Read("post-terminal-renewal-plan.json", admission.PostTerminalProofMaxBytes)
		if e != nil {
			return e
		}
		return signPostTerminalWitness(mode, key, planRaw, report)
	}
	if mode == "post-terminal-held-gateway-review" {
		proof, e := securefiles.Read("post-terminal-prior-writer.json", admission.PostTerminalProofMaxBytes)
		if e != nil {
			return e
		}
		var prior admission.ProspectivePilotProof
		var review admission.PostTerminalHeldGatewayReview
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(proof), &prior, admission.PostTerminalProofMaxBytes) != nil ||
			gatewayrpc.Decode(bytes.NewReader(report), &review) != nil || review.Signature != "" ||
			prior.GatewaySuccessorExclusion == nil || hex.EncodeToString(key.Public().(ed25519.PublicKey)) != prior.GatewaySuccessorExclusion.ReviewPublicKey {
			return managedgarm.ErrBoundary
		}
		// An independent reviewer must hold and inspect the exact original
		// and new files and actual measurement outputs before signing.
		for name, wanted := range map[string]string{
			"held-gateway-original-plan.json":        review.HeldPlanSHA256,
			"held-gateway-prior-review-packet.json":  review.PriorReviewPacketSHA256,
			"held-gateway-staged-config.json":        review.SuccessorConfigSHA256,
			"held-gateway-sealed-stock-receipt.json": review.SealedStockReceiptSHA256,
			"held-gateway-unit-inventory.txt":        review.UnitInventorySHA256,
			"held-gateway-process-inventory.txt":     review.ProcessInventorySHA256,
			"held-gateway-socket-inventory.txt":      review.SocketInventorySHA256,
		} {
			raw, e := securefiles.Read(name, 1<<20)
			if e != nil || len(raw) == 0 || fmt.Sprintf("%x", sha256.Sum256(raw)) != wanted {
				return managedgarm.ErrBoundary
			}
		}
		refs, e := securefiles.Read("held-gateway-role-sources.json", admission.PostTerminalProofMaxBytes)
		var sources []admission.PostTerminalRoleSource
		if e != nil || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(refs), &sources, admission.PostTerminalProofMaxBytes) != nil ||
			len(sources) == 0 || admission.PostTerminalRoleSourcesDigest(sources) != review.RoleSourcesSHA256 {
			return managedgarm.ErrBoundary
		}
		if review.PublicWebhookSuccessorSHA256 != "" {
			// The stage-only packet contains both ordered chains and the exact
			// historic proof, config digests and horizon. Independently inspect
			// actual public certificate staging before signing this packet.
			raw, e := securefiles.Read("held-gateway-public-webhook-successor.json", admission.PostTerminalProofMaxBytes)
			var chain admission.PostTerminalPublicWebhookChain
			if e != nil || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), &chain, admission.PostTerminalProofMaxBytes) != nil ||
				chain.SuccessorReviewDigest() != review.PublicWebhookSuccessorSHA256 ||
				!admission.VerifyPublicWebhookSuccessorReview(chain, prior, time.Now().UTC()) {
				return managedgarm.ErrBoundary
			}
		}
		review.Signature = hex.EncodeToString(ed25519.Sign(key, admission.PostTerminalHeldGatewaySigningBytes(review)))
		if !admission.VerifyPostTerminalHeldGatewayReview(review, prior, time.Now().UTC()) {
			return managedgarm.ErrBoundary
		}
		raw, e := json.Marshal(review)
		if e != nil {
			return e
		}
		return write("post-terminal-held-gateway-reviewed.json", raw)
	}
	if mode == "post-terminal-upstream-observer" {
		receipt, e := securefiles.Read("native-post-terminal-renewal.json", admission.PostTerminalProofMaxBytes)
		if e != nil {
			return e
		}
		enrolled, e := securefiles.Read("enrolled-observation.json", 16384)
		if e != nil {
			return e
		}
		sig, e := managedgarm.SignPostTerminalUpstreamObservation(key, report, receipt, enrolled)
		if e != nil {
			return e
		}
		return write("upstream-stock-ingress-evidence.sig", sig)
	}
	if mode == "gateway-successor" || mode == "gateway-successor-exclusion" {
		writer, e := securefiles.Read("writer.json", 1<<20)
		if e != nil {
			return e
		}
		var raw, sig []byte
		if mode == "gateway-successor" {
			custody, err := securefiles.Read("custody.json", 4096)
			if err != nil {
				return err
			}
			raw, sig, e = managedgarm.SignGatewaySuccessorReview(key, report, writer, custody)
		} else {
			raw, sig, e = managedgarm.SignGatewaySuccessorExclusionReview(key, report, writer)
		}
		if e != nil {
			return e
		}
		if write("native-gateway-successor-review.json", raw) != nil || write("native-gateway-successor-review.sig", sig) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-abort" {
		writer, err := securefiles.Read("writer.json", 1<<20)
		if err != nil {
			return err
		}
		raw, sig, err := managedgarm.SignGatewaySuccessorAbort(key, report, writer)
		if err != nil {
			return err
		}
		var binding struct{ PlanSHA256 string }
		if json.Unmarshal(raw, &binding) != nil || len(binding.PlanSHA256) != 64 {
			return managedgarm.ErrBoundary
		}
		prefix := "native-gateway-successor-abort-" + binding.PlanSHA256 + "-"
		if write(prefix+"review.json", raw) != nil || write(prefix+"review.sig", sig) != nil || write(prefix+"writer.json", writer) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-recovery" {
		writer, e := securefiles.Read("writer.json", 1<<20)
		if e != nil {
			return e
		}
		raw, sig, e := managedgarm.SignGatewaySuccessorRecovery(key, report, writer)
		if e != nil {
			return e
		}
		if write("native-gateway-successor-recovery-review.json", raw) != nil || write("native-gateway-successor-recovery-review.sig", sig) != nil || write("native-gateway-successor-recovery-writer.json", writer) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("recovery_review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-release" {
		raw, sig, err := managedgarm.SignGatewaySuccessorRelease(key, report)
		if err != nil {
			return err
		}
		if write("gateway-successor-release.json", raw) != nil || write("gateway-successor-release.sig", sig) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("release_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	const base = "controller-url-"
	prefix := base
	var original, signature, ca []byte
	if current {
		prefix += "current-"
		original, err = securefiles.Read(base+"review.json", 16384)
		if err != nil {
			return err
		}
		signature, err = securefiles.Read(base+"review.sig", 64)
	} else {
		ca, err = securefiles.Read(base+"ca.pem", 64<<10)
	}
	if err != nil {
		return err
	}
	certs, evidence := map[string][]byte{}, map[string][]byte{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		evidence[role], err = securefiles.Read(prefix+role+"-evidence.json", 16384)
		if err != nil {
			return err
		}
		if !current {
			certs[role], err = securefiles.Read(base+role+"-cert.pem", 64<<10)
			if err != nil {
				return err
			}
		}
	}
	var raw, sig, pub []byte
	if mode == "enrolled" {
		var binding struct{ PostTerminalRenewalSHA256 string }
		if json.Unmarshal(report, &binding) != nil {
			return managedgarm.ErrBoundary
		}
		limit := int64(1 << 20)
		if binding.PostTerminalRenewalSHA256 != "" {
			limit = admission.PostTerminalProofMaxBytes
		}
		writer, errRead := securefiles.Read("writer.json", limit)
		if errRead != nil {
			return errRead
		}
		if binding.PostTerminalRenewalSHA256 != "" {
			trust, e := securefiles.Read(prefix+"upstream-stock-ingress-evidence.json", 128<<10)
			if e != nil {
				return e
			}
			trustSig, e := securefiles.Read(prefix+"upstream-stock-ingress-evidence.sig", 64)
			if e != nil {
				return e
			}
			raw, sig, err = managedgarm.SignEnrolledReview(key, report, writer, evidence, original, signature, trust, trustSig)
		} else {
			raw, sig, err = managedgarm.SignEnrolledReview(key, report, writer, evidence, original, signature)
		}
		if err == nil {
			der, _ := x509.MarshalPKIXPublicKey(key.Public())
			pub = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		}
	} else {
		raw, sig, pub, err = managedgarm.SignOfflineRouteReview(key, report, evidence, certs, ca, original, signature)
	}
	if err != nil {
		return err
	}
	if !current && write(base+"review-public.pem", pub) != nil {
		return managedgarm.ErrBoundary
	}
	if write(prefix+"review.json", raw) != nil || write(prefix+"review.sig", sig) != nil {
		return managedgarm.ErrBoundary
	}
	public, _ := pem.Decode(pub)
	fmt.Printf("review_sha256 %x\nreviewer_spki_sha256 %x\n", sha256.Sum256(raw), sha256.Sum256(public.Bytes))
	return nil
}

// The reviewer and fence authorities use separate offline workstations and
// private keys. This command writes only a new witness file, never obtains or
// changes certificates, hosts, native custody, or the original plan.
func signPostTerminalWitness(mode string, key ed25519.PrivateKey, planRaw, witnessRaw []byte) error {
	var p admission.DIRRenewalPlan
	var w admission.DIRRenewalWitness
	if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(planRaw), &p, admission.PostTerminalProofMaxBytes) != nil || gatewayrpc.Decode(bytes.NewReader(witnessRaw), &w) != nil || p.PostTerminal == nil || p.PostTerminal.GatewaySuccessorExclusion == nil || w.Plan != p.Digest() || w.Signature != "" || w.PostTerminalContinuation != nil || w.Observed <= 0 || time.Unix(w.Observed, 0).After(time.Now().UTC()) {
		return managedgarm.ErrBoundary
	}
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	var name string
	switch mode {
	case "post-terminal-renewal-reviewer":
		if w.PostTerminalOfflineApproval != nil || w.PostTerminalSignature != "" || pub != p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey || pub == p.PostTerminalFencePublicKey {
			return managedgarm.ErrBoundary
		}
		w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(key, admission.PostTerminalRenewalSigningBytes(w)))
		if !w.ValidPostTerminalReviewer(p) {
			return managedgarm.ErrBoundary
		}
		name = "post-terminal-renewal-reviewed-witness.json"
	case "post-terminal-renewal-fence":
		if w.PostTerminalOfflineApproval != nil || pub != p.PostTerminalFencePublicKey || pub == p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey || !w.ValidPostTerminalReviewer(p) {
			return managedgarm.ErrBoundary
		}
		w.Signature = hex.EncodeToString(ed25519.Sign(key, admission.PostTerminalFenceSigningBytes(w)))
		if !(admission.DIRRenewalReceipt{Plan: p, Witness: w, Applied: time.Now().UTC()}).ValidPostTerminalTransition() {
			return managedgarm.ErrBoundary
		}
		name = "post-terminal-renewal-fenced-witness.json"
	case "post-terminal-renewal-offline-reviewer":
		if pub != p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey || pub == p.PostTerminalFencePublicKey ||
			!w.ValidPostTerminalOfflineWitnessForReview(p, time.Now().UTC()) {
			return managedgarm.ErrBoundary
		}
		w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(key, admission.PostTerminalOfflineReviewerSigningBytes(w)))
		if !(admission.DIRRenewalReceipt{Plan: p, Witness: w, Applied: time.Now().UTC()}).ValidPostTerminalTransition() {
			return managedgarm.ErrBoundary
		}
		name = "post-terminal-renewal-offline-reviewed-witness.json"
	default:
		return managedgarm.ErrBoundary
	}
	b, e := json.Marshal(w)
	if e != nil {
		return managedgarm.ErrBoundary
	}
	return write(name, b)
}

// Continuation uses deliberately separate signing domains and output paths.
// The offline signer never replaces the original plan or existing approvals.
func signPostTerminalContinuation(mode string, key ed25519.PrivateKey, planRaw, report []byte) error {
	var p admission.DIRRenewalPlan
	if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(planRaw), &p, admission.PostTerminalProofMaxBytes) != nil || p.PostTerminal == nil || p.PostTerminal.GatewaySuccessorExclusion == nil || p.PostTerminalHeldGateway == nil {
		return managedgarm.ErrBoundary
	}
	now := time.Now().UTC()
	var raw []byte
	var name string
	var err error
	switch mode {
	case "post-terminal-continuation-review":
		var review admission.PostTerminalContinuationReview
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(report), &review, admission.PostTerminalProofMaxBytes) != nil || review.Signature != "" {
			return managedgarm.ErrBoundary
		}
		// These retained, independently acquired artifacts are local to the
		// reviewer. Merely supplying a caller-authored digest is insufficient.
		if g := review.RecoveryRoster; g != nil && !continuationArtifactMatches("post-terminal-roster-evidence.json", g.EvidenceSHA256) {
			return managedgarm.ErrBoundary
		}
		if !continuationArtifactMatches("post-terminal-continuation-site-evidence.json", review.EvidenceSHA256) ||
			!continuationHostArtifactsMatch(p, review.HostStates, "post-terminal-continuation-host-", review.InitialApproval.Expires, review.Observed, now, 15*time.Minute) {
			return managedgarm.ErrBoundary
		}
		signed, e := admission.SignPostTerminalContinuationReview(p, review, key, time.Now().UTC())
		if e != nil {
			return managedgarm.ErrBoundary
		}
		raw, err = json.Marshal(signed)
		name = "post-terminal-continuation-review.json"
	case "post-terminal-continuation-approval":
		var review admission.PostTerminalContinuationReview
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(report), &review, admission.PostTerminalProofMaxBytes) != nil || review.Signature == "" {
			return managedgarm.ErrBoundary
		}
		permit, e := admission.NewPostTerminalContinuationPermit(p, review, key, now)
		if errors.Is(e, admission.ErrPostTerminalSigningWindow) {
			return e
		}
		if e != nil {
			return managedgarm.ErrBoundary
		}
		raw, err = json.Marshal(permit)
		name = "post-terminal-continuation-permit.json"
	case "post-terminal-continuation-witness":
		var w admission.DIRRenewalWitness
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(report), &w, admission.PostTerminalProofMaxBytes) != nil || w.PostTerminalContinuation == nil || w.PostTerminalOfflineApproval != nil || w.Post != nil || w.Signature != "" || w.PostTerminalSignature != "" || w.Plan != p.Digest() || !validContinuationSHA256(w.Fence) || !validContinuationSHA256(w.Queue) || w.Fence == w.Queue || w.Installed != p.InstallationSHA || w.Observed <= 0 {
			return managedgarm.ErrBoundary
		}
		if v := w.PostTerminalContinuation.RecoveryPreflight; v != nil {
			raw, e := securefiles.Read("post-terminal-continuation-native-preflight.json", 16384)
			var actual admission.PostTerminalRecoveryPreflight
			if e != nil || gatewayrpc.Decode(bytes.NewReader(raw), &actual) != nil || actual.Digest() != v.Digest() {
				return managedgarm.ErrBoundary
			}
		}
		pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
		if pub != p.PostTerminal.GatewaySuccessorExclusion.ReviewPublicKey || pub == p.PostTerminalFencePublicKey || !admission.ValidPostTerminalContinuationWitnessForReview(p, w, now) {
			return managedgarm.ErrBoundary
		}
		if !continuationArtifactMatches("post-terminal-continuation-final-fence-receipt.json", w.Fence) ||
			!continuationArtifactMatches("post-terminal-continuation-final-empty-queue-receipt.json", w.Queue) ||
			!continuationHostArtifactsMatch(p, w.PostTerminalContinuation.FinalHostStates, "post-terminal-continuation-final-host-", w.PostTerminalContinuation.Permit.Issued, w.Observed, now, 30*time.Second) ||
			!admission.ValidPostTerminalContinuationWitnessForReview(p, w, time.Now().UTC()) {
			return managedgarm.ErrBoundary
		}
		w.PostTerminalSignature = hex.EncodeToString(ed25519.Sign(key, admission.PostTerminalContinuationReviewerSigningBytes(w)))
		if !(admission.DIRRenewalReceipt{Plan: p, Witness: w, Applied: time.Now().UTC()}).ValidPostTerminalTransitionAuthorization() {
			return managedgarm.ErrBoundary
		}
		raw, err = json.Marshal(w)
		name = "post-terminal-continuation-reviewed-witness.json"
	default:
		return managedgarm.ErrBoundary
	}
	if err != nil {
		return err
	}
	return write(name, raw)
}

func validContinuationSHA256(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && hex.EncodeToString(b) == s && !bytes.Equal(b, make([]byte, sha256.Size))
}

// Fixed names are selected by the signer, not by supplied evidence. The
// digest pins the complete actual private artifact received by the reviewer.
func continuationArtifactMatches(name, digest string) bool {
	if !validContinuationSHA256(digest) {
		return false
	}
	raw, e := securefiles.Read(name, admission.PostTerminalProofMaxBytes)
	return e == nil && len(raw) != 0 && fmt.Sprintf("%x", sha256.Sum256(raw)) == digest
}

// Enforce canonical lowercase UUIDs before using original-plan pool IDs
// in filenames; do not permit an observed record to select an arbitrary path.
func continuationPoolUUID(pool string) bool {
	if len(pool) != 36 {
		return false
	}
	for i := 0; i < len(pool); i++ {
		c := pool[i]
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func continuationHostArtifactsMatch(p admission.DIRRenewalPlan, states []admission.PostTerminalContinuationHostState, prefix string, notBefore, notAfter int64, now time.Time, window time.Duration) bool {
	if len(states) != 2 || len(p.Next.BirthScopes) != 2 || notBefore <= 0 || notAfter < notBefore || time.Unix(notAfter, 0).After(now) {
		return false
	}
	seen := map[string]bool{}
	oldest := now
	for _, state := range states {
		if !continuationPoolUUID(state.PoolID) || seen[state.PoolID] || !validContinuationSHA256(state.EvidenceSHA256) {
			return false
		}
		scope, ok := p.Next.PendingBirthScope(state.PoolID)
		if !ok || state.Host != scope.Scope.Host || state.BootID != scope.BootID || state.HostIdentitySHA256 != scope.Scope.HostIdentitySHA256 || state.ReviewSHA256 != p.HostReview(state.PoolID, scope).Digest() {
			return false
		}
		raw, e := securefiles.Read(prefix+state.PoolID+".json", 16384)
		var actual dircustody.HostCommissionRenewalStatus
		if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != state.EvidenceSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &actual) != nil {
			return false
		}
		// Require the complete canonical host-status record, including explicit
		// empty fields for absent markers. The CLI emits a single final newline.
		canonical, e := json.Marshal(actual)
		if e != nil || (!bytes.Equal(raw, canonical) && !bytes.Equal(raw, append(canonical, '\n'))) {
			return false
		}
		// Equality includes absent/identical classification of each permanent
		// record, not merely the current role identity or a boolean status.
		if actual.PoolID != state.PoolID || actual.Host != state.Host || actual.BootID != state.BootID || actual.HostIdentitySHA256 != state.HostIdentitySHA256 || actual.ReviewSHA256 != state.ReviewSHA256 || actual.FloorSHA256 != state.FloorSHA256 || actual.SuccessorSHA256 != state.SuccessorSHA256 || actual.Installed != state.Installed || actual.ObservedUnix < notBefore || actual.ObservedUnix > notAfter {
			return false
		}
		observed := time.Unix(actual.ObservedUnix, 0)
		if observed.After(now) || now.Sub(observed) > window {
			return false
		}
		if observed.Before(oldest) {
			oldest = observed
		}
		seen[state.PoolID] = true
	}
	return time.Now().UTC().Sub(oldest) <= window
}
