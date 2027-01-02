//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// PostTerminalProofMaxBytes bounds the explicit offline and signed portable
// inputs containing both the historical and current prospective audit prefix,
// plus the complete configured reference census. Legacy readers retain their
// smaller limits. This is a hard security ceiling, not an unbounded stream.
const PostTerminalProofMaxBytes = 4 << 20

// The ordinary epoch-zero and reboot renewal paths retain their original
// preconditions. Only this explicit operation admits a never-used, paused
// pair with a completed gateway-successor release and audited observations.
func (s *SQLiteStore) PlanPostTerminalRenewal(ctx context.Context, req DIRRenewalRequest) (DIRRenewalPlan, error) {
	var p DIRRenewalPlan
	if s == nil || ctx == nil || req.Reboot != nil || req.PostTerminal == nil || s.writerAuthorityID != "" {
		return p, ErrRenewal
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error { var e error; p, e = s.renewalPlan(tx, req); return e })
	if err != nil {
		return DIRRenewalPlan{}, err
	}
	return p, nil
}

func (s *SQLiteStore) ApplyPostTerminalRenewal(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
	if s == nil || ctx == nil || req.Reboot != nil || req.PostTerminal == nil {
		return ErrRenewal
	}
	return s.applyRenewal(ctx, req, w, lanes, stock)
}

func (p ProspectivePilotProof) completedOriginalRelease() bool {
	return p.PostTerminalRenewal == nil && p.RenewalAuditSequence == 0 && p.Generation == 1 &&
		p.ValidAuditSuffix() && p.GatewaySuccessorExclusion != nil && p.GatewaySuccessorExclusionRelease != nil &&
		p.GatewaySuccessorExclusionRelease.Outcome == "completed" &&
		p.GatewaySuccessorExclusionRelease.AuditSequence <= p.AuditSequence &&
		p.LedgerDevice != 0 && p.LedgerInode != 0 && p.IdentityDevice != 0 && p.IdentityInode != 0 &&
		(p.LedgerDevice != p.IdentityDevice || p.LedgerInode != p.IdentityInode)
}

// samePredecessorPrefix permits only the already validated, exact appended
// reconciliation audit suffix. No historical receipt, identity or pin can vary.
func samePredecessorPrefix(previous, current ProspectivePilotProof) bool {
	if !previous.completedOriginalRelease() || !current.completedOriginalRelease() ||
		current.AuditSequence < previous.AuditSequence ||
		len(current.AuditSuffix) < len(previous.AuditSuffix) ||
		!slices.Equal(previous.AuditSuffix, current.AuditSuffix[:len(previous.AuditSuffix)]) {
		return false
	}
	current.AuditSuffix = previous.AuditSuffix
	current.AuditSequence = previous.AuditSequence
	current.ObservedAt = previous.ObservedAt
	return reflect.DeepEqual(previous, current)
}

func (s *SQLiteStore) bindPostTerminalRenewal(tx *sql.Tx, req DIRRenewalRequest, p *DIRRenewalPlan, epoch int64, nonce string) error {
	prior := req.PostTerminal
	if !nonZeroDigest(req.PostTerminalManagedEvidenceSHA256) || req.PostTerminalValidThrough == nil || !req.PostTerminalValidThrough.After(s.now().UTC().Add(24*time.Hour)) || req.PostTerminalValidThrough.After(s.now().UTC().Add(30*24*time.Hour)) {
		return ErrRenewal
	}
	if !prior.completedOriginalRelease() || epoch <= 0 || nonce == "" || !p.Authority.GrantsPaused || p.Authority.Status != "active" ||
		p.Authority.Generation != 1 || req.PostTerminalIdentityFile == "" || prior.ObservedAt.IsZero() || prior.ObservedAt.After(s.now().UTC()) || !prior.ObservedAt.After(prior.GatewaySuccessorExclusionRelease.ReleasedAt) ||
		p.Original.Spec.WriterAuthorityID != prior.AuthorityID || p.Original.PayloadHash != prior.ActivationSHA256 ||
		p.Authority.LastOperationSeq != prior.PauseOperationSequence {
		return ErrRenewal
	}
	var status Tier1ActiveStatusReport
	if s.inspectActiveTier1StatusTx(tx, &status) != nil || status.State != "grants_paused" || status.PendingOperationCount != 0 ||
		status.UnresolvedCreateCount != 0 || status.UnresolvedDispatchCount != 0 || status.UnresolvedRetirementCount != 0 ||
		status.HeldChargeCount != 0 || status.ActiveGrantCount != 0 || status.PendingHandover != nil || len(status.GuardedDirPools) != 0 {
		return ErrRenewal
	}
	identity, e := sqliteRuntimePrivatePath(req.PostTerminalIdentityFile, true)
	if e != nil || identity == s.path {
		return ErrRenewal
	}
	raw, e := securefiles.Read(identity, 65)
	if e != nil || strings.TrimSuffix(string(raw), "\n") != prior.LineageID {
		return ErrRenewal
	}
	_, dd, di, e := prospectivePilotFile(s.path)
	if e != nil {
		return ErrRenewal
	}
	_, id, ii, e := prospectivePilotFile(identity)
	if e != nil {
		return ErrRenewal
	}
	current := ProspectivePilotProof{LedgerDevice: dd, LedgerInode: di, IdentityDevice: id, IdentityInode: ii}
	if s.inspectPausedProspectivePilotTx(tx, status, &current) != nil || !samePredecessorPrefix(*prior, current) || current.AuditSequence != p.LastAudit {
		return ErrRenewal
	}
	// Offline transaction evidence is not a new authenticated RPC. Preserve the
	// observation timestamp of the separately witnessed predecessor to make the
	// plan deterministic. The two signatures cover current audit head and epoch.
	current.ObservedAt = prior.ObservedAt
	previousRaw, e := json.Marshal(prior)
	if e != nil {
		return ErrRenewal
	}
	p.PostTerminal = &current
	p.PostTerminalPriorSHA256 = evidenceDigest(previousRaw)
	p.PostTerminalEpoch = epoch
	p.PostTerminalNonceSHA256 = evidenceDigest([]byte(nonce))
	v := req.PostTerminalValidThrough.UTC()
	p.PostTerminalValidThrough = &v
	p.PostTerminalManagedEvidenceSHA256 = req.PostTerminalManagedEvidenceSHA256
	p.PostTerminalRoleRoster = make(map[string]string, len(req.PostTerminalRoleRoster))
	for k, v := range req.PostTerminalRoleRoster {
		p.PostTerminalRoleRoster[k] = v
	}
	p.PostTerminalRoleSources = slices.Clone(req.PostTerminalRoleSources)
	if req.PostTerminalHeldGateway != nil {
		if !VerifyPostTerminalHeldGatewayReview(*req.PostTerminalHeldGateway, *prior, s.now().UTC()) || !req.PostTerminalHeldGateway.CheckLocalAbsence() {
			return ErrRenewal
		}
		r := *req.PostTerminalHeldGateway
		p.PostTerminalHeldGateway = &r
	}
	slices.SortFunc(p.PostTerminalRoleSources, func(a, b PostTerminalRoleSource) int { return strings.Compare(a.key(), b.key()) })
	return nil
}

// The independently measured complete prior role roster is part of both
// signatures. Require exact cardinality and DER equality, plus every native
// activation role and both sealed maintenance roles and managed gateway
// server. Extra transport roles are explicit; none acquires authority.
func (p DIRRenewalPlan) validPostTerminalRoleRoster() bool {
	if len(p.Pins) != len(p.PostTerminalRoleRoster) || len(p.Pins) > 256 || len(p.Pins) < 23 {
		return false
	}
	for _, pin := range p.Pins {
		if p.PostTerminalRoleRoster[pin.Role] != pin.Previous || !nonZeroDigest(pin.Previous) ||
			pin.Role == MetadataCallbackRenewalRole && (pin.PreviousCA != pin.InstalledCA || pin.PreviousCAKey != pin.InstalledCAKey) {
			return false
		}
	}
	for _, b := range p.Original.Spec.BirthScopes {
		if !nonZeroDigest(p.PostTerminalRoleRoster["external-client/stock-maintenance-"+b.Authority.ProviderName]) {
			return false
		}
	}
	return nonZeroDigest(p.PostTerminalRoleRoster["external-server/managed-gateway-stock"]) && p.validPostTerminalRoleSources()
}

// PostTerminalRoleSource records every independently measured actual
// configuration certificate/issuer reference. The native CLI verifies all
// corresponding old configuration snapshot digests are in the reviewed
// installation package; the independent reviewer verifies the complete
// configured inventory on each relevant host before signing.
type PostTerminalRoleSource struct {
	Role                     string `json:"role"`
	Kind                     string `json:"kind"`
	Source                   string `json:"source"`
	SnapshotAlias            string `json:"snapshot_alias"`
	ConfigField              string `json:"config_field"`
	ConfigBaseDir            string `json:"config_base_dir,omitempty"`
	ConfigSHA256             string `json:"config_sha256"`
	CertificatePath          string `json:"certificate_path"`
	PreviousDER              string `json:"previous_der_sha256"`
	PreviousBundleSHA256     string `json:"previous_bundle_sha256,omitempty"`
	Reference                string `json:"reference,omitempty"`
	SourceBootID             string `json:"source_boot_id,omitempty"`
	SourceHostIdentitySHA256 string `json:"source_host_identity_sha256,omitempty"`
}

func (r PostTerminalRoleSource) key() string {
	return r.Role + "\x00" + r.Kind + "\x00" + r.Source + "\x00" + r.SnapshotAlias + "\x00" + r.ConfigField + "\x00" + r.ConfigSHA256 + "\x00" + r.CertificatePath + "\x00" + r.Reference
}
func validRoleSourceField(s string) bool {
	if !strings.HasPrefix(s, "/") || len(s) > 4096 || strings.ContainsRune(s, 0) {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == '~' {
			if i+1 >= len(s) || s[i+1] != '0' && s[i+1] != '1' {
				return false
			}
			i++
		}
	}
	return true
}
func (p DIRRenewalPlan) validPostTerminalRoleSources() bool {
	wantedCoverage := 2*len(p.Pins) + 2*len(p.PostTerminalGitHubTransport)
	public := p.PostTerminalPublicWebhookChain
	if public != nil {
		wantedCoverage-- // System public trust is independently reviewed, not a fabricated service issuer config field.
	}
	if len(p.PostTerminalRoleSources) < wantedCoverage || len(p.PostTerminalRoleSources) > 4096 {
		return false
	}
	pins := map[string]RenewalPin{}
	for _, pin := range p.Pins {
		pins[pin.Role] = pin
	}
	coverage := map[string]bool{}
	previous := ""
	publicSource := false
	if !p.validHostHeldObserverSources() {
		return false
	}
	for _, ref := range p.PostTerminalRoleSources {
		pin, ok := pins[ref.Role]
		key := ref.key()
		special := !ok && p.githubTransportSourceMatches(ref)
		if (!ok && !special) || key <= previous || !bindingName(ref.Source) || !bindingName(ref.SnapshotAlias) || !validRoleSourceField(ref.ConfigField) || ref.ConfigBaseDir != "" && (!filepath.IsAbs(ref.ConfigBaseDir) || filepath.Clean(ref.ConfigBaseDir) != ref.ConfigBaseDir) || !nonZeroDigest(ref.ConfigSHA256) || !filepath.IsAbs(ref.CertificatePath) ||
			filepath.Clean(ref.CertificatePath) != ref.CertificatePath || len(ref.CertificatePath) >= 4096 || strings.ContainsRune(ref.CertificatePath, 0) {
			return false
		}
		if special {
			coverage[ref.Role+"\x00"+ref.Kind] = true
			previous = key
			continue
		}
		if ref.PreviousBundleSHA256 != "" {
			return false
		}
		if ref.Reference != "" && ref.Reference != HostHeldObserverReference {
			if ref.Reference != "sealed-gateway-pin" || p.PostTerminalHeldGateway == nil || ref.SnapshotAlias != "sealed-stock-gateway" || ref.ConfigSHA256 != p.PostTerminalHeldGateway.SealedStockReceiptSHA256 || ref.ConfigBaseDir != "" || HeldGatewayPinField(ref.Role) == "" || ref.ConfigField != HeldGatewayPinField(ref.Role) {
				return false
			}
		}
		if ref.Role == PublicWebhookRenewalRole && public != nil {
			if ref.Kind != "leaf" || ref.Reference != "" {
				return false
			}
			if ref.Source == public.SourceHost && ref.SnapshotAlias == "external-trust/upstream-stock-ingress" &&
				ref.ConfigField == "/PublicCertificate" && ref.ConfigBaseDir == "" &&
				ref.ConfigSHA256 == public.PreviousConfigSHA256 && ref.CertificatePath == public.SourceCertificatePath {
				publicSource = true
			}
		}
		switch ref.Kind {
		case "leaf":
			if ref.PreviousDER != pin.Previous {
				return false
			}
		case "issuer":
			if ref.PreviousDER != pin.PreviousCA {
				return false
			}
		default:
			return false
		}
		coverage[ref.Role+"\x00"+ref.Kind] = true
		previous = key
	}
	return len(coverage) == wantedCoverage && (public == nil || publicSource)
}

// PostTerminalRenewalSigningBytes is signed by the original gateway review
// key, before the separately enrolled fence key signs the full witness.
func PostTerminalRenewalSigningBytes(w DIRRenewalWitness) []byte {
	w.Signature = ""
	w.PostTerminalSignature = ""
	raw, _ := json.Marshal(w)
	return append([]byte("garm-post-terminal-expired-leaf-renewal/v1\x00"), raw...)
}

// validPostTerminalPlanAt is the shared structural plan gate for both
// independently signed live witnesses and offline exact-plan approvals.
func (p DIRRenewalPlan) validPostTerminalPlanAt(at time.Time) bool {
	old := p.PostTerminal
	if old == nil || !old.completedOriginalRelease() || p.Reboot != nil ||
		!nonZeroDigest(p.PostTerminalPriorSHA256) || p.PostTerminalEpoch <= 0 || !nonZeroDigest(p.PostTerminalNonceSHA256) || !nonZeroDigest(p.PostTerminalManagedEvidenceSHA256) || p.PostTerminalValidThrough == nil || !slices.Contains(p.PostTerminalExpiredRoles, "writer") || !slices.Contains(p.PostTerminalExpiredRoles, "operator") ||
		!p.validPostTerminalRoleRoster() || !p.validHeldGateway(at) || !p.validPublicWebhookChain(at) || !p.validGitHubTransport(at) || !p.validPostTerminalTrustPins(at) || p.LastAudit != old.AuditSequence || p.Authority.Generation != 1 || p.NextGeneration != 2 || !p.Authority.GrantsPaused ||
		p.Authority.Status != "active" || p.Authority.AuthorityID != old.AuthorityID || p.Authority.LastOperationSeq != old.PauseOperationSequence ||
		p.Original.PayloadHash != old.ActivationSHA256 || p.Original.RecordSequence <= 0 || p.Original.RecordSequence >= old.PauseOperationSequence || p.Original.Spec.LineageID != old.LineageID ||
		p.Original.Spec.WriterAuthorityID != old.AuthorityID || p.Original.Spec.ControllerID != old.ControllerID ||
		p.Original.Spec.QualificationID != old.QualificationID || p.Original.Spec.GatewayClientLeaf != old.GatewayClientLeafSHA256 ||
		p.Original.Spec.AllocatorClientLeaf != old.AllocatorClientLeafSHA256 ||
		!at.After(old.GatewaySuccessorExclusionRelease.ReleasedAt) {
		return false
	}
	if _, e := p.MetadataCallbackSuccessor(); e != nil {
		return false
	}
	_, oldHash, e := canonicalTier1ActivationPayload(p.Original.Spec)
	if e != nil || oldHash != old.ActivationSHA256 || !sameProofBirthScopes(old.BirthScopes, p.Original.Spec.BirthScopes) {
		return false
	}
	next, e := p.successor()
	if e != nil || !reflect.DeepEqual(next, p.Next) || next.WriterAuthorityID == old.AuthorityID || next.WriterAuthorityID == "" {
		return false
	}
	return true
}

func (w DIRRenewalWitness) validPostTerminalSignature(p DIRRenewalPlan) bool {
	if p.PostTerminal == nil {
		return w.PostTerminalContinuation == nil && w.PostTerminalOfflineApproval == nil && w.PostTerminalSignature == "" && p.PostTerminalPriorSHA256 == "" && p.PostTerminalEpoch == 0 && p.PostTerminalNonceSHA256 == "" && p.PostTerminalValidThrough == nil && len(p.PostTerminalExpiredRoles) == 0 && p.PostTerminalManagedEvidenceSHA256 == "" && p.PostTerminalFencePublicKey == "" && len(p.PostTerminalRoleRoster) == 0 && len(p.PostTerminalRoleSources) == 0 && p.PostTerminalHeldGateway == nil && len(p.PostTerminalTrustPins) == 0 && p.PostTerminalPublicWebhookChain == nil && len(p.PostTerminalGitHubTransport) == 0
	}
	if w.Post != nil || w.Plan != p.Digest() {
		return false
	}
	if w.PostTerminalContinuation != nil {
		if !w.validPostTerminalContinuation(p, time.Unix(w.Observed, 0)) {
			return false
		}
	} else if !p.validPostTerminalPlanAt(time.Unix(w.Observed, 0)) {
		return false
	}
	old := p.PostTerminal
	key, e := hex.DecodeString(old.GatewaySuccessorExclusion.ReviewPublicKey)
	sig, se := hex.DecodeString(w.PostTerminalSignature)
	if e != nil || se != nil || len(key) != ed25519.PublicKeySize || hex.EncodeToString(sig) != w.PostTerminalSignature {
		return false
	}
	if w.PostTerminalContinuation != nil {
		return ed25519.Verify(ed25519.PublicKey(key), PostTerminalContinuationReviewerSigningBytes(w), sig)
	}
	if w.PostTerminalOfflineApproval != nil {
		fence, err := hex.DecodeString(p.PostTerminalFencePublicKey)
		return err == nil && w.validPostTerminalOfflineApproval(p, ed25519.PublicKey(fence), time.Unix(w.Observed, 0)) &&
			ed25519.Verify(ed25519.PublicKey(key), PostTerminalOfflineReviewerSigningBytes(w), sig)
	}
	return ed25519.Verify(ed25519.PublicKey(key), PostTerminalRenewalSigningBytes(w), sig)
}

// ValidPostTerminalReviewer verifies the original reviewer signature before
// the independent fence signer is allowed to authorize the same plan.
func (w DIRRenewalWitness) ValidPostTerminalReviewer(p DIRRenewalPlan) bool {
	return p.PostTerminal != nil && w.validPostTerminalSignature(p)
}

// PostTerminalFenceSigningBytes is the existing fence domain. It includes the
// original reviewer signature and excludes only the fence signature.
func PostTerminalFenceSigningBytes(w DIRRenewalWitness) []byte {
	w.Signature = ""
	raw, _ := json.Marshal(w)
	return append([]byte("dir-old-writer-fenced-empty-queue-installed/v1\x00"), raw...)
}

// ValidPostTerminalTransition independently verifies the original reviewer
// signature and exact original/effective activation relationship. The offline
// native reader additionally checks the separately held fence anchor/seal.
func (r DIRRenewalReceipt) ValidPostTerminalTransition() bool {
	return r.validRecoveryInventoryReceipt() && r.ValidPostTerminalTransitionAuthorization()
}

// ValidPostTerminalTransitionAuthorization allows the offline original
// reviewer to check its live signature before native observations exist. It
// never validates a committed receipt or permits an apply by itself.
func (r DIRRenewalReceipt) ValidPostTerminalTransitionAuthorization() bool {
	p, w := r.Plan, r.Witness
	if p.PostTerminal == nil || !w.validPostTerminalSignature(p) || !nonZeroDigest(w.Fence) || !nonZeroDigest(w.Queue) || w.Fence == w.Queue ||
		w.Installed != p.InstallationSHA || !freshBirth(r.Applied, time.Unix(w.Observed, 0)) || r.Applied.IsZero() ||
		!r.Applied.After(p.PostTerminal.GatewaySuccessorExclusionRelease.ReleasedAt) {
		return false
	}
	if !p.PostTerminalValidThrough.After(r.Applied.Add(24*time.Hour)) || !p.validPublicWebhookChain(r.Applied) || !p.validGitHubTransport(r.Applied) {
		return false
	}
	fenceSig, e := hex.DecodeString(w.Signature)
	fenceKey, kerr := hex.DecodeString(p.PostTerminalFencePublicKey)
	fencePin := GatewaySuccessorReviewKeySHA256(ed25519.PublicKey(fenceKey))
	reviewerPin := p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256
	if kerr != nil || len(fenceKey) != ed25519.PublicKeySize || hex.EncodeToString(fenceKey) != p.PostTerminalFencePublicKey ||
		fencePin == reviewerPin || !separateRenewalKeys(p.Pins, fencePin) || !separateRenewalKeys(p.Pins, reviewerPin) {
		return false
	}
	if w.PostTerminalContinuation != nil {
		if !w.validPostTerminalContinuation(p, r.Applied) {
			return false
		}
	} else if w.PostTerminalOfflineApproval != nil {
		if !w.validPostTerminalOfflineApproval(p, ed25519.PublicKey(fenceKey), r.Applied) {
			return false
		}
	} else if e != nil || len(fenceSig) != ed25519.SignatureSize || hex.EncodeToString(fenceSig) != w.Signature ||
		!ed25519.Verify(ed25519.PublicKey(fenceKey), PostTerminalFenceSigningBytes(w), fenceSig) {
		return false
	}

	for _, pin := range p.Pins {
		if !r.Applied.Before(pin.ValidUntil) || !pin.ValidUntil.After(*p.PostTerminalValidThrough) || slices.Contains(p.PostTerminalExpiredRoles, pin.Role) && pin.Previous == pin.Installed {
			return false
		}
	}
	return true
}

func (p DIRRenewalPlan) postTerminalObservationFresh(w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) bool {
	if p.PostTerminal == nil {
		return true
	}
	t := time.Unix(w.Observed, 0)
	if !stock.ObservedAt().After(t) {
		return false
	}
	for _, l := range lanes {
		actual, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		if !ok || !actual.ObservedAt.After(t) || !l.Commission.ObservedAt().After(t) || !l.Pool.Pool().ObservedAt().After(t) {
			return false
		}
	}
	return true
}

func sameProofBirthScopes(actual []ProspectivePilotScope, births []Tier1BirthScope) bool {
	var scopes []ProspectivePilotScope
	for _, birth := range births {
		sc := birth.Scope
		scopes = append(scopes, ProspectivePilotScope{sc.PoolID, sc.RepositoryID, sc.Host, sc.GroupID, birth.Authority.ProviderName, birth.Authority.ClientFingerprint, birth.ReceiptSHA256, sc.RepositoryNumericID})
	}
	return reflect.DeepEqual(scopes, actual)
}

// Keep the predecessor immutable and compare the effective current proof
// separately. The audit sequence is never reset in the database or output.
func (p ProspectivePilotProof) validPostTerminalAuditSuffix() bool {
	r := p.PostTerminalRenewal
	if r == nil || !r.ValidPostTerminalTransition() || p.RenewalAuditSequence != r.Plan.LastAudit+1 || p.AuditSequence < p.RenewalAuditSequence {
		return false
	}
	old := r.Plan.PostTerminal
	next := r.Plan.Next
	_, effective, e := canonicalTier1ActivationPayload(next)
	if e != nil || effective != p.ActivationSHA256 || p.AuthorityID != next.WriterAuthorityID || p.Generation != r.Plan.NextGeneration ||
		p.GatewayClientLeafSHA256 != next.GatewayClientLeaf || p.AllocatorClientLeafSHA256 != next.AllocatorClientLeaf ||
		p.PauseOperationSHA256 != old.PauseOperationSHA256 || p.PauseOperationSequence != old.PauseOperationSequence ||
		p.OpenReconciliationAtPauseSequence != old.OpenReconciliationAtPauseSequence ||
		p.LineageID != old.LineageID || p.ControllerID != old.ControllerID || p.QualificationID != old.QualificationID ||
		p.LedgerDevice != old.LedgerDevice || p.LedgerInode != old.LedgerInode || p.IdentityDevice != old.IdentityDevice || p.IdentityInode != old.IdentityInode ||
		!p.ObservedAt.After(r.Applied) || !reflect.DeepEqual(p.GatewaySuccessorExclusionHistory, old.GatewaySuccessorExclusionHistory) ||
		!reflect.DeepEqual(p.GatewaySuccessorExclusion, old.GatewaySuccessorExclusion) || !reflect.DeepEqual(p.GatewaySuccessorExclusionRelease, old.GatewaySuccessorExclusionRelease) {
		return false
	}
	if !sameProofBirthScopes(p.BirthScopes, next.BirthScopes) {
		return false
	}
	n := len(old.AuditSuffix)
	if len(p.AuditSuffix) <= n || !slices.Equal(old.AuditSuffix, p.AuditSuffix[:n]) || p.AuditSuffix[n] != (ProspectivePilotAudit{Sequence: p.RenewalAuditSequence, Kind: renewalAudit, LockID: r.Digest()}) {
		return false
	}
	// Validate the observed administrative tail in a synthetic compatibility
	// projection only. The actual persisted/output sequence and exact prefix
	// remain untouched; no new lock or arbitrary audit event is admitted.
	projected := *old
	projected.AuditSuffix = slices.Clone(old.AuditSuffix)
	for _, row := range p.AuditSuffix[n+1:] {
		if row.Kind == GatewaySuccessorExclusionAcquiredAudit || row.Kind == GatewaySuccessorExclusionReleasedAudit || row.Kind == renewalAudit || row.Sequence <= p.RenewalAuditSequence {
			return false
		}
		row.Sequence--
		projected.AuditSuffix = append(projected.AuditSuffix, row)
	}
	projected.AuditSequence = p.AuditSequence - 1
	return projected.ValidAuditSuffix()
}

// Exact immutable handover, rather than a generic exception to the
// unused-ledger guard; older generation cannot be used again.
func verifyPostTerminalHandover(tx *sql.Tx, r DIRRenewalReceipt) bool {
	var count int
	if tx.QueryRow("SELECT COUNT(*) FROM tier1_writer_handovers").Scan(&count) != nil || count != 1 {
		return false
	}
	var from, to uint64
	var id, fromAuth, toAuth, state, created, committed string
	if tx.QueryRow("SELECT next_generation,request_id,from_generation,from_authority_id,to_authority_id,state,created_at,committed_at FROM tier1_writer_handovers").Scan(&to, &id, &from, &fromAuth, &toAuth, &state, &created, &committed) != nil ||
		from != r.Plan.Authority.Generation || to != r.Plan.NextGeneration || fromAuth != r.Plan.Authority.AuthorityID || toAuth != r.Plan.Next.WriterAuthorityID ||
		id != r.Witness.Plan || state != "committed" || created != r.Applied.Format(time.RFC3339Nano) || committed != created {
		return false
	}
	var seq int64
	var raw, digest string
	if tx.QueryRow("SELECT sequence,payload,digest FROM tier1_dir_renewal WHERE id=1").Scan(&seq, &raw, &digest) != nil || seq != r.Plan.LastAudit+1 || digest != r.Digest() || !nativeAuditMatches(tx, seq, renewalAudit, digest) {
		return false
	}
	b, e := json.Marshal(r)
	return e == nil && bytes.Equal(b, []byte(raw))
}

// VerifyPostTerminalRenewalPlatformRecords is the supervisor-side check of
// actual independent B platform enrollment and completed native commit. A
// portable receipt and its self-contained signatures are not sufficient:
// the fixed root-owned fence key, one-way plan floor and exact sealed receipt
// marker must all exist in the trusted local platform namespace. This is a
// read-only check; it cannot enroll keys, publish approval or create a seal.
func VerifyPostTerminalRenewalPlatformRecords(r DIRRenewalReceipt) bool {
	if !r.ValidPostTerminalTransition() {
		return false
	}
	lineage := r.Plan.Original.Spec.LineageID
	if !nonZeroDigest(lineage) {
		return false
	}
	anchor, e := renewalAnchor(lineage)
	seal, se := renewalSeal(lineage)
	return e == nil && se == nil && anchor == r.Plan.Digest() && seal == r.Digest() &&
		r.Witness.verify(r.Plan, r.Applied, true) == nil
}
