//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// Recovery is deliberately limited to the original disabled pair, before
// first use. Original activation, enrollments and audit records are immutable.
const renewalAudit = "dir_dormant_renewal/v1"

var renewalCatalog = observationCatalog{"tier1_dir_renewal", []string{
	"CREATE TABLE tier1_dir_renewal (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL REFERENCES audit(sequence), payload TEXT NOT NULL, digest TEXT NOT NULL CHECK(length(digest)=64)) STRICT",
	"CREATE TRIGGER dir_renewal_permanent BEFORE DELETE ON tier1_dir_renewal BEGIN SELECT RAISE(ABORT,'permanent renewal'); END",
	"CREATE TRIGGER dir_renewal_immutable BEFORE UPDATE ON tier1_dir_renewal BEGIN SELECT RAISE(ABORT,'immutable renewal'); END",
}}

// Adding a trigger to a table checked by v33 writers prevents an old binary
// from loading the original role map after recovery.
const renewalFloor = "CREATE TRIGGER tier1_renewal_floor BEFORE UPDATE ON tier1_writer_authority WHEN NEW.generation<2 OR NEW.authority_id=(SELECT writer_authority_id FROM tier1_active_activations WHERE id=1) BEGIN SELECT RAISE(ABORT,'retired writer'); END"

func checkRenewalCatalog(tx *sql.Tx, expected map[string]int) bool {
	ok, err := renewalCatalog.check(tx, false)
	if err != nil {
		return false
	}
	if !ok {
		return true
	}
	var ddl string
	if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name='tier1_renewal_floor' AND tbl_name='tier1_writer_authority'").Scan(&ddl) != nil || ddl != renewalFloor {
		return false
	}
	expected["tier1_writer_authority"]++
	return true
}

type RenewalInventoryPin struct {
	EndpointSHA string `json:"endpoint_sha256"`
	ServerSPKI  string `json:"server_spki_sha256"`
}
type DIRRenewalPlan struct {
	Original                          Tier1ActivationRecord           `json:"original"`
	Authority                         Tier1WriterAuthorityState       `json:"authority"`
	LastAudit                         int64                           `json:"last_audit"`
	PolicySHA                         string                          `json:"policy_sha256"`
	Readers                           map[string]RenewalInventoryPin  `json:"physical_readers"`
	StockBinary                       string                          `json:"stock_binary_sha256"`
	RecipeSHA                         string                          `json:"recipe_sha256"`
	InstallationSHA                   string                          `json:"installation_sha256"`
	Pins                              []RenewalPin                    `json:"pins"`
	Next                              Tier1ActivationSpec             `json:"next"`
	NextGeneration                    uint64                          `json:"next_generation"`
	Reboot                            *RebootReview                   `json:"reboot,omitempty"`
	PostTerminal                      *ProspectivePilotProof          `json:"post_terminal,omitempty"`
	PostTerminalPriorSHA256           string                          `json:"post_terminal_prior_sha256,omitempty"`
	PostTerminalEpoch                 int64                           `json:"post_terminal_epoch,omitempty"`
	PostTerminalNonceSHA256           string                          `json:"post_terminal_nonce_sha256,omitempty"`
	PostTerminalValidThrough          *time.Time                      `json:"post_terminal_valid_through,omitempty"`
	PostTerminalManagedEvidenceSHA256 string                          `json:"post_terminal_managed_evidence_sha256,omitempty"`
	PostTerminalRoleRoster            map[string]string               `json:"post_terminal_role_roster,omitempty"`
	PostTerminalRoleSources           []PostTerminalRoleSource        `json:"post_terminal_role_sources,omitempty"`
	PostTerminalHeldGateway           *PostTerminalHeldGatewayReview  `json:"post_terminal_held_gateway,omitempty"`
	PostTerminalGitHubTransport       []PostTerminalGitHubTransport   `json:"post_terminal_github_transport,omitempty"`
	PostTerminalPublicWebhookChain    *PostTerminalPublicWebhookChain `json:"post_terminal_public_webhook_chain,omitempty"`
	PostTerminalTrustPins             []PostTerminalTrustPin          `json:"post_terminal_trust_pins,omitempty"`
	PostTerminalFencePublicKey        string                          `json:"post_terminal_fence_public_key,omitempty"`
	PostTerminalExpiredRoles          []string                        `json:"post_terminal_expired_roles,omitempty"`
}

func (p DIRRenewalPlan) Digest() string {
	raw, err := json.Marshal(p)
	if err != nil {
		return ""
	}
	return evidenceDigest(append([]byte(renewalAudit+"\x00"), raw...))
}

type DIRRenewalWitness struct {
	Plan                        string                           `json:"plan_sha256"`
	Fence                       string                           `json:"fence_receipt_sha256"`
	Queue                       string                           `json:"empty_queue_receipt_sha256"`
	Installed                   string                           `json:"verified_installation_sha256"`
	Observed                    int64                            `json:"observed_unix"`
	Signature                   string                           `json:"signature_hex"`
	Post                        *RebootEvidence                  `json:"post_barrier,omitempty"`
	PostTerminalSignature       string                           `json:"post_terminal_signature,omitempty"`
	PostTerminalOfflineApproval *PostTerminalOfflineApproval     `json:"post_terminal_offline_approval,omitempty"`
	PostTerminalContinuation    *PostTerminalContinuationWitness `json:"post_terminal_continuation,omitempty"`
}

type DIRRenewalReceipt struct {
	Plan              DIRRenewalPlan            `json:"plan"`
	Witness           DIRRenewalWitness         `json:"witness"`
	Applied           time.Time                 `json:"applied_at"`
	RecoveryInventory *RecoveryInventoryReceipt `json:"recovery_inventory,omitempty"`
}

// The independent platform publishes a one-way floor outside the writer
// restore domain. A pending floor blocks startup even on an older database.
func renewalAnchor(lineage string) (string, error) {
	return readRenewalMarker("/etc/garm-tier1-renewal-", lineage)
}
func renewalSeal(lineage string) (string, error) {
	return readRenewalMarker("/etc/garm-tier1-sealed-", lineage)
}
func readRenewalMarker(prefix, lineage string) (string, error) {
	if !nonZeroDigest(lineage) {
		return "", ErrRenewal
	}
	raw, err := securefiles.ReadRootPublicRecord(prefix + lineage)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	id := strings.TrimSuffix(string(raw), "\n")
	if err != nil || !nonZeroDigest(id) {
		return "", ErrRenewal
	}
	return id, nil
}

// The platform may enroll the verifier after a draft. An absent verifier
// permits planning only. A malformed or unreadable record always blocks.
func renewalFenceKey() (ed25519.PublicKey, string, error) {
	raw, err := securefiles.ReadRootPublicRecord("/etc/garm-tier1-fence-ed25519")
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", ErrRenewal
	}
	encoded := strings.TrimSuffix(string(raw), "\n")
	key, err := hex.DecodeString(encoded)
	if err != nil || hex.EncodeToString(key) != encoded || !ed25519key.ValidPublicKey(key) {
		return nil, "", ErrRenewal
	}
	id := renewalKeyDigest(ed25519.PublicKey(key))
	if !nonZeroDigest(id) {
		return nil, "", ErrRenewal
	}
	return key, id, nil
}

func (w DIRRenewalWitness) verify(plan DIRRenewalPlan, now time.Time, historical bool) error {
	if w.Post != nil && !w.validHistory(plan) || !w.validPostTerminalSignature(plan) {
		return ErrRenewal
	}
	if w.Plan != plan.Digest() || !nonZeroDigest(w.Plan) || !nonZeroDigest(w.Fence) || !nonZeroDigest(w.Queue) || w.Fence == w.Queue ||
		w.Installed != plan.InstallationSHA || !freshBirth(now, time.Unix(w.Observed, 0)) {
		return ErrRenewal
	}
	anchor, err := renewalAnchor(plan.Original.Spec.LineageID)
	if err != nil || anchor != w.Plan {
		return ErrRenewal
	}
	key, fence, err := renewalFenceKey()
	if err != nil || key == nil || plan.PostTerminal != nil && plan.PostTerminalFencePublicKey != hex.EncodeToString(key) {
		return ErrRenewal
	}
	// An earlier sealed receipt can be read in its exact original form.
	// A new authorization always requires the complete key inventory.
	if !historical || slices.ContainsFunc(plan.Pins, func(p RenewalPin) bool {
		return p.LeafKey != "" || p.PreviousCAKey != "" || p.InstalledCAKey != ""
	}) {
		if !separateRenewalKeys(plan.Pins, fence) || plan.PostTerminal != nil && (fence == plan.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 || !separateRenewalKeys(plan.Pins, plan.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256)) {
			return ErrRenewal
		}
	}
	if w.PostTerminalContinuation != nil {
		if !w.validPostTerminalContinuation(plan, now) {
			return ErrRenewal
		}
		return nil
	}
	if w.PostTerminalOfflineApproval != nil {
		if !w.validPostTerminalOfflineApproval(plan, key, now) {
			return ErrRenewal
		}
		return nil
	}
	sig, err := hex.DecodeString(w.Signature)
	w.Signature = ""
	body, e := json.Marshal(w)
	if err != nil || e != nil || !ed25519.Verify(key, append([]byte("dir-old-writer-fenced-empty-queue-installed/v1\x00"), body...), sig) {
		return ErrRenewal
	}
	return nil
}

func readRenewal(tx *sql.Tx) (DIRRenewalReceipt, bool, error) {
	var r DIRRenewalReceipt
	ok, err := renewalCatalog.check(tx, false)
	if err != nil || !ok {
		return r, false, err
	}
	var raw, digest string
	var seq int64
	if tx.QueryRow("SELECT sequence,payload,digest FROM tier1_dir_renewal WHERE id=1").Scan(&seq, &raw, &digest) != nil ||
		json.Unmarshal([]byte(raw), &r) != nil || digest != evidenceDigest([]byte(raw)) || !nativeAuditMatches(tx, seq, renewalAudit, digest) {
		return r, false, ErrRenewal
	}
	canonical, e := json.Marshal(r)
	p := r.Plan
	expected := p.LastAudit + 1
	stage, exists, err := rebootRecord(tx)
	if err != nil || exists != (p.Reboot != nil) {
		return r, false, ErrRenewal
	}
	if exists {
		if stage.Plan.Digest() != p.Digest() || !r.Witness.validHistory(p) || !stage.accepts(r.Witness) {
			return r, false, ErrRenewal
		}
		expected = r.Witness.Post.Barrier.Head + 1
	} else if r.Witness.Post != nil {
		return r, false, ErrRenewal
	}
	if e != nil || string(canonical) != raw || expected != seq || p.PostTerminal != nil && !r.ValidPostTerminalTransition() || p.Authority.Generation != 1 || p.NextGeneration != 2 ||
		p.Authority.AuthorityID != p.Original.Spec.WriterAuthorityID || p.Next.WriterAuthorityID == p.Authority.AuthorityID ||
		r.Witness.Plan != p.Digest() {
		return r, false, ErrRenewal
	}
	var linked bool
	if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM tier1_writer_handovers h,tier1_writer_authority a WHERE h.next_generation=2 AND h.from_generation=1 AND h.state='committed' AND h.request_id=? AND h.from_authority_id=? AND h.to_authority_id=? AND a.generation>=2 AND (a.generation>2 OR a.authority_id=h.to_authority_id) AND a.authority_id!=h.from_authority_id)`, r.Witness.Plan, p.Authority.AuthorityID, p.Next.WriterAuthorityID).Scan(&linked) != nil || !linked {
		return r, false, ErrRenewal
	}
	return r, true, nil
}

func applyEnrolledScopes(tx *sql.Tx, spec *Tier1ActivationSpec) error {
	for _, b := range spec.BirthScopes {
		if err := verifyPreparedBirth(tx, spec.LineageID, b); err != nil {
			return err
		}
	}
	r, ok, err := readRenewal(tx)
	if err != nil {
		return err
	}
	if ok {
		original, hash, err := canonicalTier1ActivationPayload(*spec)
		reviewed, _, e := canonicalTier1ActivationPayload(r.Plan.Original.Spec)
		if err != nil || e != nil || original != reviewed || hash != r.Plan.Original.PayloadHash {
			return ErrRenewal
		}
		next, err := r.Plan.successor()
		actual, _, a := canonicalTier1ActivationPayload(next)
		approved, _, b := canonicalTier1ActivationPayload(r.Plan.Next)
		if err != nil || a != nil || b != nil || actual != approved {
			return ErrRenewal
		}
		*spec = next
	}
	return applyActiveScopeExpansions(tx, spec)
}

// Check the external floor before opening the writer. Offline backups can
// still validate their immutable record without access to a live trust root.
func checkRenewalFloor(tx *sql.Tx, lineage string, serving bool) error {
	anchor, err := renewalAnchor(lineage)
	if err != nil {
		return err
	}
	r, ok, err := readRenewal(tx)
	stage, exists, stageErr := rebootRecord(tx)
	if stageErr != nil || exists && (!ok || stage.Permit.verify(stage.Plan, stage.At, true) != nil) {
		return ErrRenewal
	}
	seal, e := renewalSeal(lineage)
	if err != nil || e != nil || ok != (anchor != "") || ok && (anchor != r.Witness.Plan || r.Witness.verify(r.Plan, r.Applied, true) != nil) ||
		(seal != "" && (!ok || seal != r.Digest())) || (serving && ok && seal == "") {
		return ErrRenewal
	}
	return nil
}

type DIRRenewalRequest struct {
	Reboot                            *RebootInput                       `json:"reboot,omitempty"`
	PostTerminal                      *ProspectivePilotProof             `json:"post_terminal,omitempty"`
	PostTerminalIdentityFile          string                             `json:"-"`
	PostTerminalValidThrough          *time.Time                         `json:"post_terminal_valid_through,omitempty"`
	PostTerminalManagedEvidenceSHA256 string                             `json:"post_terminal_managed_evidence_sha256,omitempty"`
	PostTerminalRoleRoster            map[string]string                  `json:"post_terminal_role_roster,omitempty"`
	PostTerminalRoleSources           []PostTerminalRoleSource           `json:"post_terminal_role_sources,omitempty"`
	PostTerminalHeldGateway           *PostTerminalHeldGatewayReview     `json:"post_terminal_held_gateway,omitempty"`
	PostTerminalTrustAnchors          []PostTerminalTrustAnchor          `json:"post_terminal_trust_anchors,omitempty"`
	PostTerminalGitHubTransport       []PostTerminalGitHubTransportInput `json:"post_terminal_github_transport,omitempty"`
	PostTerminalPublicWebhook         *PublicWebhookChainInput           `json:"post_terminal_public_webhook,omitempty"`
	Certificates                      []RenewalCertificate               `json:"certificates"`
	Readers                           map[string]RenewalInventoryPin     `json:"physical_readers"`
	StockBinary                       string                             `json:"stock_binary_sha256"`
	RecipeSHA                         string                             `json:"recipe_sha256"`
	InstallationSHA                   string                             `json:"installation_sha256"`
}

func (s *SQLiteStore) renewalPlan(tx *sql.Tx, req DIRRenewalRequest) (DIRRenewalPlan, error) {
	var p DIRRenewalPlan
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
	if req.PostTerminal == nil && (req.PostTerminalHeldGateway != nil || req.PostTerminalPublicWebhook != nil || len(req.PostTerminalGitHubTransport) != 0) || err != nil || auth.Generation != 1 || auth.Status != "active" && auth.Status != "fenced" || auth.AuthorityID != act.Spec.WriterAuthorityID ||
		len(act.Spec.BirthScopes) != 2 || len(act.Spec.Scopes) != 0 || len(act.Spec.Owners) != 0 || len(act.Spec.PreparedStockRoutes) != 0 ||
		!nativeAuditMatches(tx, act.RecordSequence, tier1ActiveActivationAudit, act.Spec.QualificationID) ||
		len(req.Readers) != 2 || !nonZeroDigest(req.StockBinary) || !nonZeroDigest(req.RecipeSHA) || !nonZeroDigest(req.InstallationSHA) {
		return p, ErrRenewal
	}
	if requireUnusedBirthLedger(tx, true) != nil || checkDirHandover(tx) != nil {
		return p, ErrTier1UnresolvedHandover
	}
	ops, creates, dispatches, retirements, err := countUnresolvedMutationsTx(tx)
	if err != nil || ops+creates+dispatches+retirements != 0 {
		return p, ErrTier1UnresolvedHandover
	}
	var prepared int
	if tx.QueryRow("SELECT count(*) FROM tier1_dir_birth_enrollments").Scan(&prepared) != nil || prepared != 2 ||
		tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&p.LastAudit) != nil || p.LastAudit < auth.LastOperationSeq {
		return p, ErrRenewal
	}
	c, ready, epoch, nonce, err := sqliteMetadata(tx)
	if err != nil {
		return p, ErrRenewal
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return p, ErrRenewal
	}
	a, err := json.Marshal(policy)
	if err != nil {
		return p, ErrRenewal
	}
	p.Original, p.Authority, p.PolicySHA = act, auth, evidenceDigest(a)
	p.StockBinary, p.Readers = req.StockBinary, req.Readers
	stage, exists, err := rebootRecord(tx)
	if err != nil {
		return p, ErrRenewal
	}
	if req.Reboot == nil {
		if exists || ready || policy.Revision != 1 || req.PostTerminal == nil && (epoch != 0 || nonce != "") {
			return p, ErrRenewal
		}
		wanted, e := dormantTwoLanePolicy(c, act.Spec.BirthScopes)
		if e != nil {
			return p, e
		}
		wanted.Revision = policy.Revision
		b, e := json.Marshal(wanted)
		if e != nil || !bytes.Equal(a, b) {
			return p, ErrRenewal
		}
		if req.PostTerminal != nil {
			if err := s.bindPostTerminalRenewal(tx, req, &p, epoch, nonce); err != nil {
				return p, err
			}
		}
	} else {
		if req.PostTerminal != nil {
			return p, ErrRenewal
		}
		originalEpoch, e := rebootBaseline(tx, &p, epoch)
		if e != nil {
			return p, e
		}
		r := classifyReboot(tx, p, *req.Reboot, c, policy, originalEpoch)
		if len(r.Refusals) != 0 {
			return p, ErrRenewal
		}
		p.Reboot = &r.Review
	}
	for _, b := range act.Spec.BirthScopes {
		reader := req.Readers[b.Scope.PoolID]
		if !nonZeroDigest(reader.EndpointSHA) || !nonZeroDigest(reader.ServerSPKI) {
			return p, ErrRenewal
		}
	}

	p.NextGeneration, p.RecipeSHA, p.InstallationSHA = 2, req.RecipeSHA, req.InstallationSHA
	certs := slices.Clone(req.Certificates)
	if len(certs) < len(renewalRoles(&act.Spec)) || len(certs) > 256 {
		return p, ErrRenewal
	}
	slices.SortFunc(certs, func(a, b RenewalCertificate) int { return strings.Compare(a.Role, b.Role) })
	now := s.now().UTC()
	for _, cert := range certs {
		server := cert.Role == "writer" || strings.HasPrefix(cert.Role, "external-server/") || strings.HasPrefix(cert.Role, "owner-server/") || strings.HasPrefix(cert.Role, "custody/") || strings.HasPrefix(cert.Role, "guardian/")
		if p.PostTerminal != nil && cert.Role == PublicWebhookRenewalRole {
			if p.PostTerminalPublicWebhookChain != nil {
				return p, ErrRenewal
			}
			pin, public, e := inspectPublicWebhook(req, p, cert, now)
			if e != nil {
				return p, e
			}
			p.PostTerminalPublicWebhookChain = public
			p.Pins = append(p.Pins, pin)
			continue
		}
		pin, err := cert.inspect(now, server)
		if p.PostTerminal != nil && cert.Role == MetadataCallbackRenewalRole {
			pin, err = InspectMetadataCallbackRenewal(cert, now)
		}
		if err != nil {
			return p, ErrRenewal
		}
		if p.PostTerminal != nil {
			prior, err := readRenewalCertificate(cert.Previous)
			if err != nil || !pin.ValidUntil.After(*p.PostTerminalValidThrough) {
				return p, ErrRenewal
			}
			if !now.Before(prior.NotAfter) {
				if pin.Previous == pin.Installed {
					return p, ErrRenewal
				}
				p.PostTerminalExpiredRoles = append(p.PostTerminalExpiredRoles, cert.Role)
			}
		}
		p.Pins = append(p.Pins, pin)
	}
	fencePublic, fence, err := renewalFenceKey()
	if err != nil || !separateRenewalKeys(p.Pins, fence) || p.PostTerminal != nil && (!slices.Contains(p.PostTerminalExpiredRoles, "writer") || !slices.Contains(p.PostTerminalExpiredRoles, "operator") || fence == p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256 || !separateRenewalKeys(p.Pins, p.PostTerminal.GatewaySuccessorExclusion.ReviewKeySHA256)) {
		return p, ErrRenewal
	}
	if p.PostTerminal != nil {
		if len(fencePublic) != ed25519.PublicKeySize {
			return p, ErrRenewal
		}
		p.PostTerminalFencePublicKey = hex.EncodeToString(fencePublic)
		if err := bindPostTerminalTrustAnchors(req, &p, now, fence); err != nil {
			return p, err
		}
	}
	if err := bindGitHubTransport(req, &p, now); err != nil {
		return p, err
	}
	if p.PostTerminal != nil {
		if _, e := p.MetadataCallbackSuccessor(); e != nil {
			return p, e
		}
	}
	if p.PostTerminal != nil && (!p.validPostTerminalRoleRoster() || !p.validHeldGateway(now) || !p.validPublicWebhookChain(now) || (req.PostTerminalPublicWebhook != nil) != (p.PostTerminalPublicWebhookChain != nil)) {
		return p, ErrRenewal
	}
	p.Next, err = p.successor()
	if err != nil || exists && stage.Plan.Digest() != p.Digest() || p.Next.WriterAuthorityID == auth.AuthorityID {
		return p, ErrRenewal
	}
	return p, nil
}

func (s *SQLiteStore) PlanDormantRenewal(ctx context.Context, req DIRRenewalRequest) (DIRRenewalPlan, error) {
	var p DIRRenewalPlan
	if req.Reboot != nil || req.PostTerminal != nil {
		return p, ErrRenewal
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		p, err = s.renewalPlan(tx, req)
		return err
	})
	if err != nil {
		return DIRRenewalPlan{}, err
	}
	return p, nil
}

func (p DIRRenewalPlan) verifyEmpty(lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, now time.Time) error {
	if len(lanes) != 2 || len(p.Next.BirthScopes) != 2 || stock.ExecutableSHA256() != p.StockBinary {
		return ErrRenewal
	}
	clients := map[string]string{}
	for _, pin := range p.Pins {
		clients[pin.Role] = pin.Installed
	}
	var exact managedsource.DormantScope
	first := p.Next.BirthScopes[0]
	pins := map[string]bool{first.CommissionerSPKI: true, p.Next.BirthScopes[1].CommissionerSPKI: true}
	endpoints := map[string]bool{}
	for _, b := range p.Next.BirthScopes {
		sc := b.Scope
		i := slices.IndexFunc(lanes, func(l DormantBirthLaneEvidence) bool { return l.Commission.Scope() == sc })
		if i < 0 {
			return ErrRenewal
		}
		l := lanes[i]
		physical, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		pool := stock.Pool(sc.PoolID).Pool()
		reader := p.Readers[sc.PoolID]
		if !ok || l.Commission.ObserverLeaf() != clients["observer/"+sc.PoolID] || l.Physical.ReaderLeaf() != clients["reader/"+sc.PoolID] ||
			reader.EndpointSHA != evidenceDigest([]byte(l.PhysicalEndpoint)) || reader.ServerSPKI != l.PhysicalServerSPKI || pins[l.PhysicalServerSPKI] || endpoints[l.PhysicalEndpoint] || !dormantPhysicalMatches(physical, b, now) ||
			!l.Commission.Valid() || l.Commission.BootID() != b.BootID || l.Commission.ServerSPKI() != b.CommissionerSPKI || !freshBirth(now, l.Commission.ObservedAt()) ||
			!b.matchesStock(pool) || !freshBirth(now, pool.ObservedAt()) || b.SourceIdentity != first.SourceIdentity {
			return ErrRenewal
		}
		pins[l.PhysicalServerSPKI], endpoints[l.PhysicalEndpoint] = true, true
		exact.Pools = append(exact.Pools, sc.PoolID)
		exact.Providers = append(exact.Providers, b.Authority.ProviderName)
		exact.Repositories = append(exact.Repositories, sc.RepositoryID)
	}
	slices.Sort(exact.Pools)
	slices.Sort(exact.Providers)
	slices.Sort(exact.Repositories)
	exact.Providers = slices.Compact(exact.Providers)
	if !stock.Verified(first.SourceIdentity, p.Next.ControllerID, exact, now) {
		return ErrRenewal
	}
	return nil
}

// Require a separately enrolled fence witness before contacting any reader.
func (p DIRRenewalPlan) Authorize(w DIRRenewalWitness) error {
	if seal, err := renewalSeal(p.Next.LineageID); err != nil || seal != "" {
		return ErrRenewal
	}
	return w.verify(p, time.Now().UTC(), false)
}

func (r DIRRenewalReceipt) Digest() string {
	raw, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return evidenceDigest(raw)
}

// ApplyDormantRenewal re-derives the reviewed plan inside BEGIN IMMEDIATE.
// No RPC runs while the writer transaction is held.
func (s *SQLiteStore) ApplyDormantRenewal(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
	if req.Reboot != nil || req.PostTerminal != nil {
		return ErrRenewal
	}
	return s.applyRenewal(ctx, req, w, lanes, stock)
}

func (s *SQLiteStore) ApplyRebootRenewal(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
	if req.Reboot == nil || w.Post == nil {
		return ErrRenewal
	}
	return s.applyRenewal(ctx, req, w, lanes, stock)
}

func (s *SQLiteStore) applyRenewal(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
	if w.PostTerminalContinuation != nil {
		return ErrRenewal
	}
	return s.applyRenewalExact(ctx, req, w, lanes, stock, nil)
}

// The distinct continuation entry point may use the immutable original plan
// only after rederiving all actual current inputs using the separately signed
// fresh held review. Ordinary renewal never enters this path.
func (s *SQLiteStore) applyRenewalExact(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, original *DIRRenewalPlan) error {
	if s.writerAuthorityID != "" || (original != nil) != (w.PostTerminalContinuation != nil) {
		return ErrRenewal
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		p, err := s.renewalPlan(tx, req)
		if err != nil {
			return err
		}
		if original != nil {
			if !SamePostTerminalContinuationPlan(*original, p) || p.PostTerminalHeldGateway == nil ||
				!reflect.DeepEqual(*p.PostTerminalHeldGateway, w.PostTerminalContinuation.Review.FreshHeldGateway) {
				return ErrRenewal
			}
			p = *original
		}
		now := s.now().UTC()
		if p.Authorize(w) != nil || p.verifyEmpty(lanes, stock, now) != nil || !p.postTerminalObservationFresh(w, lanes, stock) {
			return ErrRenewal
		}
		if verifyPost(tx, p, w, lanes, stock, now) != nil {
			return ErrRenewal
		}
		expected, status := p.LastAudit+1, p.Authority.Status
		if p.Reboot != nil {
			expected, status = w.Post.Barrier.Head+1, "fenced"
			if stopRebootIntake(tx) != nil {
				return ErrRenewal
			}
		}
		recovery, ok := p.recoveryInventory(w, lanes, stock, now)
		if !ok {
			return ErrRenewal
		}
		raw, err := json.Marshal(DIRRenewalReceipt{Plan: p, Witness: w, Applied: now, RecoveryInventory: recovery})
		if err != nil {
			return err
		}
		if original != nil && len(raw) > PostTerminalProofMaxBytes {
			return ErrRenewal
		}
		digest := evidenceDigest(raw)
		seq, err := nativeAuditSequence(tx, renewalAudit, digest, now)
		if err != nil || seq != expected {
			return ErrRenewal
		}
		if _, err = renewalCatalog.check(tx, true); err != nil {
			return err
		}
		if _, err = tx.Exec(renewalFloor); err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO tier1_dir_renewal(id,sequence,payload,digest) VALUES(1,?,?,?)", seq, string(raw), digest); err != nil {
			return err
		}
		stamp := now.Format(time.RFC3339Nano)
		if _, err = tx.Exec(`INSERT INTO tier1_writer_handovers(next_generation,request_id,from_generation,from_authority_id,to_authority_id,state,created_at,committed_at) VALUES(2,?,1,?,?,'committed',?,?)`, w.Plan, p.Authority.AuthorityID, p.Next.WriterAuthorityID, stamp, stamp); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE tier1_writer_authority SET generation=2,authority_id=?,status='active',grants_paused=1,last_operation_seq=?,updated_at=? WHERE id=1 AND generation=1 AND authority_id=? AND status=?`, p.Next.WriterAuthorityID, seq, stamp, p.Authority.AuthorityID, status)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n != 1 {
			return ErrRenewal
		}
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || !auth.GrantsPaused || auth.AuthorityID != p.Next.WriterAuthorityID || act.Spec.WriterAuthorityID != auth.AuthorityID || auth.Generation != 2 || checkRenewalFloor(tx, s.runtimeID, false) != nil {
			return ErrRenewal
		}
		now = s.now().UTC()
		for _, pin := range p.Pins {
			if !now.Before(pin.ValidUntil) {
				return ErrRenewal
			}
		}
		if p.Authorize(w) != nil || w.Post != nil && !freshBirth(now, w.Post.Barrier.Began) {
			return ErrRenewal
		}
		return p.verifyEmpty(lanes, stock, now)
	})
}

func (s *SQLiteStore) ReadDormantRenewal(ctx context.Context) (DIRRenewalReceipt, error) {
	var r DIRRenewalReceipt
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if checkRenewalFloor(tx, s.runtimeID, false) != nil {
			return ErrRenewal
		}
		if _, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, false); err != nil {
			return err
		}
		var ok bool
		var err error
		r, ok, err = readRenewal(tx)
		if err != nil || !ok {
			return ErrRenewal
		}
		return nil
	})
	if err != nil {
		return DIRRenewalReceipt{}, err
	}
	return r, nil
}
