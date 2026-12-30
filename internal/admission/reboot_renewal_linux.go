package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

const rebootFenceAudit = "dir_reboot_fenced/v1"

var rebootJournal = observationCatalog{"tier1_reboot_fence", []string{
	"CREATE TABLE tier1_reboot_fence (id INTEGER PRIMARY KEY CHECK(id=1), sequence INTEGER NOT NULL REFERENCES audit(sequence), payload TEXT NOT NULL) STRICT",
	"CREATE TRIGGER reboot_fence_immutable BEFORE UPDATE ON tier1_reboot_fence BEGIN SELECT RAISE(ABORT,'immutable reboot fence'); END",
	"CREATE TRIGGER reboot_fence_permanent BEFORE DELETE ON tier1_reboot_fence BEGIN SELECT RAISE(ABORT,'permanent reboot fence'); END",
}}

type rebootStage struct {
	Plan   DIRRenewalPlan
	Permit DIRRenewalWitness
	At     time.Time
}
type RebootChallenge struct {
	Plan      string    `json:"plan_sha256"`
	Epoch     int64     `json:"epoch"`
	Head      int64     `json:"audit_sequence"`
	Began     time.Time `json:"began_at"`
	Challenge string    `json:"challenge_sha256"`
}
type RebootEvidence struct {
	Barrier RebootChallenge               `json:"barrier"`
	History string                        `json:"history_sha256"`
	Hosts   map[string]RebootHostEvidence `json:"hosts_by_pool"`
	// One independently archived, positive zero-history inspection per
	// domain. The signed scope covers every original and every past epoch.
	EmptyHistory map[string]string `json:"verified_never_used_receipts"`
	RoleReadback map[string]string `json:"installed_role_receipts"`
}
type RebootHostEvidence struct {
	Previous string `json:"previous_boot"`
	Current  string `json:"current_boot"`
	Seal     string `json:"original_seal_sha256"`
	Readback string `json:"host_renewal_sha256"`
	Custody  string `json:"empty_storage_history_sha256"`
	Handoff  string `json:"empty_handoff_history_sha256"`
}

func rebootRecord(tx *sql.Tx) (rebootStage, bool, error) {
	var r rebootStage
	ok, e := rebootJournal.check(tx, false)
	if e != nil || !ok {
		return r, false, e
	}
	var seq int64
	var payload string
	if tx.QueryRow("SELECT sequence,payload FROM tier1_reboot_fence WHERE id=1").Scan(&seq, &payload) != nil || json.Unmarshal([]byte(payload), &r) != nil || r.Plan.Reboot == nil || r.Permit.Post != nil || seq != r.Plan.LastAudit+1 || r.Permit.Plan != r.Plan.Digest() || !nativeAuditMatches(tx, seq, rebootFenceAudit, evidenceDigest([]byte(payload))) {
		return r, false, ErrRenewal
	}
	b, _ := json.Marshal(r)
	if string(b) != payload {
		return r, false, ErrRenewal
	}
	return r, true, nil
}
func (p DIRRenewalPlan) successor() (Tier1ActivationSpec, error) {
	next, e := renewSpec(p.Original.Spec, p.Pins)
	if e != nil || p.Reboot == nil {
		return next, e
	}
	if len(next.BirthScopes) != 2 || len(p.Reboot.Boots) != 2 || !nonZeroDigest(p.Reboot.History) {
		return next, ErrRenewal
	}
	for _, pin := range p.Pins {
		if pin.Installed == pin.Previous {
			return next, ErrRenewal
		}
	}
	for i := range next.BirthScopes {
		b := &next.BirthScopes[i]
		boot := p.Reboot.Boots[b.Scope.PoolID]
		if !routeUUID(boot) || boot == p.Original.Spec.BirthScopes[0].BootID || boot == p.Original.Spec.BirthScopes[1].BootID {
			return next, ErrRenewal
		}
		b.BootID = boot
		b.ReceiptSHA256 = b.digest(next.LineageID)
	}
	if next.BirthScopes[0].BootID == next.BirthScopes[1].BootID {
		return next, ErrRenewal
	}
	return next, ValidateTier1ActivationSpec(next)
}
func (w DIRRenewalWitness) validHistory(p DIRRenewalPlan) bool {
	x := w.Post
	if x == nil || p.Reboot == nil || x.Barrier.Plan != p.Digest() || x.Barrier.Epoch <= p.Reboot.Epoch || x.Barrier.Head != p.LastAudit+1+x.Barrier.Epoch-p.Reboot.Epoch || !nonZeroDigest(x.Barrier.Challenge) || !time.Unix(w.Observed, 0).After(x.Barrier.Began) || !freshBirth(time.Unix(w.Observed, 0), x.Barrier.Began) || x.History != p.Reboot.History || len(x.Hosts) != 2 || len(x.RoleReadback) != len(p.Pins) {
		return false
	}
	seen := map[string]bool{w.Plan: true, x.Barrier.Challenge: true, x.History: true}
	take := func(s string) bool {
		if !nonZeroDigest(s) || seen[s] {
			return false
		}
		seen[s] = true
		return true
	}
	if !take(w.Queue) || !take(w.Fence) || !take(w.Installed) {
		return false
	}
	domains := []string{"stock", "queues", "originals", "dispatches", "grants", "storage", "retirements", "writers", "registrations", "intake"}
	if len(x.EmptyHistory) != len(domains) {
		return false
	}
	for _, k := range domains {
		if !take(x.EmptyHistory[k]) {
			return false
		}
	}
	for _, pin := range p.Pins {
		if !take(x.RoleReadback[pin.Role]) {
			return false
		}
	}
	for _, b := range p.Original.Spec.BirthScopes {
		id := b.Scope.PoolID
		h := x.Hosts[id]
		seal, readback := p.hostProof(id)
		if h.Previous != b.BootID || h.Current != p.Reboot.Boots[id] || !take(h.Custody) || !take(h.Handoff) || !take(h.Seal) || !take(h.Readback) || h.Seal != seal || h.Readback != readback {
			return false
		}
	}
	return true
}
func (s *SQLiteStore) RebootPreflight(ctx context.Context, in RebootInput) (RebootPreflight, error) {
	return renewalRecords(securefiles.ReadRootPublicRecord).preflight(s, ctx, in)
}

func (records renewalRecords) preflight(s *SQLiteStore, ctx context.Context, in RebootInput) (RebootPreflight, error) {
	var v RebootPreflight
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, false)
		if e != nil {
			return e
		}
		p := DIRRenewalPlan{Original: act, Authority: auth}
		if e = tx.QueryRow("SELECT max(sequence) FROM audit").Scan(&p.LastAudit); e != nil {
			return e
		}
		c, _, epoch, _, e := sqliteMetadata(tx)
		if e != nil {
			return e
		}
		policy, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return e
		}
		if auth.Generation != 1 || auth.AuthorityID != act.Spec.WriterAuthorityID || len(act.Spec.BirthScopes) != 2 || len(act.Spec.Scopes) != 0 || len(act.Spec.Owners) != 0 || len(act.Spec.PreparedStockRoutes) != 0 || auth.Status != "active" && auth.Status != "fenced" {
			v.Route = "hold"
			v.hold("unsupported_authority_or_scope")
			return nil
		}
		if r, ok, e := rebootRecord(tx); e != nil {
			return e
		} else if ok {
			v = RebootPreflight{Route: "fenced_installation", Review: *r.Plan.Reboot, Refusals: []string{}}
			base, err := records.rebootBaseline(tx, &p, epoch)
			p.Readers, p.StockBinary = r.Plan.Readers, r.Plan.StockBinary
			current := classifyReboot(tx, p, in, c, policy, base)
			if err != nil || len(current.Refusals) != 0 || fleetHash(current.Review) != fleetHash(v.Review) || r.Plan.PolicySHA != fleetHash(policy) {
				v.Route = "hold"
				v.hold("fence_changed")
			}
			return nil
		}
		v = classifyReboot(tx, p, in, c, policy, epoch)
		if len(v.Refusals) > 0 {
			v.Route = "hold"
		}
		return nil
	})
	return v, e
}
func (s *SQLiteStore) FenceReboot(ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness) error {
	return renewalRecords(securefiles.ReadRootPublicRecord).fenceReboot(s, ctx, req, w)
}

func (records renewalRecords) fenceReboot(s *SQLiteStore, ctx context.Context, req DIRRenewalRequest, w DIRRenewalWitness) error {
	if req.Reboot == nil || s.writerAuthorityID != "" || w.Post != nil {
		return ErrRenewal
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		p, e := records.plan(s, tx, req)
		if e != nil {
			return e
		}
		if stage, ok, e := rebootRecord(tx); e != nil {
			return e
		} else if ok {
			if stage.Permit.Plan == w.Plan && fleetHash(stage.Permit) == fleetHash(w) {
				return nil
			}
			return ErrRenewal
		}
		now := s.now().UTC()
		if records.authorize(p, w) != nil {
			return ErrRenewal
		}
		stage := rebootStage{p, w, now}
		b, e := json.Marshal(stage)
		if e != nil || len(b) > 1<<20 {
			return ErrRenewal
		}
		if _, e = rebootJournal.check(tx, true); e != nil {
			return e
		}
		seq, e := nativeAuditSequence(tx, rebootFenceAudit, evidenceDigest(b), now)
		if e != nil || seq != p.LastAudit+1 {
			return ErrRenewal
		}
		if _, e = tx.Exec("INSERT INTO tier1_reboot_fence VALUES(1,?,?)", seq, string(b)); e != nil {
			return e
		}
		if _, e = tx.Exec("UPDATE tier1_writer_authority SET status='fenced',grants_paused=1,updated_at=? WHERE id=1", now.Format(time.RFC3339Nano)); e != nil {
			return e
		}
		_, e = tx.Exec("UPDATE metadata SET ready=0,nonce='',began_at='' WHERE id=1")
		return e
	})
}
func activeChallenge(tx *sql.Tx, p DIRRenewalPlan) (RebootChallenge, error) {
	var x RebootChallenge
	var nonce, at string
	if tx.QueryRow("SELECT epoch,nonce,began_at,(SELECT max(sequence) FROM audit) FROM metadata WHERE id=1 AND ready=0").Scan(&x.Epoch, &nonce, &at, &x.Head) != nil || len(nonce) != 32 {
		return x, ErrRenewal
	}
	t, e := time.Parse(time.RFC3339Nano, at)
	if e != nil || x.Epoch <= p.Reboot.Epoch || x.Head != p.LastAudit+1+x.Epoch-p.Reboot.Epoch {
		return x, ErrRenewal
	}
	x.Plan = p.Digest()
	x.Began = t.UTC()
	x.Challenge = fleetHash([]any{"reboot-barrier/v1", x, nonce})
	return x, nil
}
func (s *SQLiteStore) BeginReboot(ctx context.Context, req DIRRenewalRequest) (RebootChallenge, error) {
	return renewalRecords(securefiles.ReadRootPublicRecord).beginReboot(s, ctx, req)
}

func (records renewalRecords) beginReboot(s *SQLiteStore, ctx context.Context, req DIRRenewalRequest) (RebootChallenge, error) {
	var x RebootChallenge
	if s.writerAuthorityID != "" || req.Reboot == nil {
		return x, ErrRenewal
	}
	p, e := records.planReboot(s, ctx, req)
	if e != nil {
		return x, e
	}
	if e = s.readTransaction(ctx, func(tx *sql.Tx) error {
		stage, ok, e := rebootRecord(tx)
		if e != nil || !ok || stage.Plan.Digest() != p.Digest() {
			return ErrRenewal
		}
		return nil
	}); e != nil {
		return x, e
	}
	fence, e := s.BeginReconciliation(ctx)
	if e != nil {
		return x, e
	}
	e = s.readTransaction(ctx, func(tx *sql.Tx) error {
		var e error
		x, e = activeChallenge(tx, p)
		if e != nil || fence.Epoch != x.Epoch || x.Challenge != challengeDigest(x, fence.Nonce) {
			return ErrRenewal
		}
		return nil
	})
	return x, e
}
func challengeDigest(x RebootChallenge, nonce string) string {
	x.Challenge = ""
	return fleetHash([]any{"reboot-barrier/v1", x, nonce})
}
func (s *SQLiteStore) PlanReboot(ctx context.Context, req DIRRenewalRequest) (DIRRenewalPlan, error) {
	return renewalRecords(securefiles.ReadRootPublicRecord).planReboot(s, ctx, req)
}

func (records renewalRecords) planReboot(s *SQLiteStore, ctx context.Context, req DIRRenewalRequest) (DIRRenewalPlan, error) {
	var p DIRRenewalPlan
	if req.Reboot == nil || s.writerAuthorityID != "" {
		return p, ErrRenewal
	}
	e := s.readTransaction(ctx, func(tx *sql.Tx) error { var e error; p, e = records.plan(s, tx, req); return e })
	if e != nil {
		return DIRRenewalPlan{}, e
	}
	return p, nil
}
func (stage rebootStage) accepts(w DIRRenewalWitness) bool {
	if w.Post == nil || w.Plan != stage.Permit.Plan || w.Installed != stage.Permit.Installed || w.Fence != stage.Permit.Fence || w.Post.Barrier.Began.Before(stage.At) {
		return false
	}
	// The pre-fence queue receipt cannot stand in for any post-barrier
	// inspection, even when the new queue receipt itself is distinct.
	old := stage.Permit.Queue
	if old == w.Queue || old == w.Installed || old == w.Fence {
		return false
	}
	for _, receipt := range w.Post.EmptyHistory {
		if receipt == old {
			return false
		}
	}
	for _, receipt := range w.Post.RoleReadback {
		if receipt == old {
			return false
		}
	}
	for _, h := range w.Post.Hosts {
		if h.Custody == old || h.Handoff == old || h.Seal == old || h.Readback == old {
			return false
		}
	}
	return true
}
func verifyPost(tx *sql.Tx, p DIRRenewalPlan, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, now time.Time) error {
	if p.Reboot == nil {
		if w.Post != nil {
			return ErrRenewal
		}
		return nil
	}
	stage, ok, e := rebootRecord(tx)
	if e != nil || !ok || !stage.accepts(w) {
		return ErrRenewal
	}
	x, e := activeChallenge(tx, p)
	if e != nil || !w.validHistory(p) || x != w.Post.Barrier || !freshBirth(now, x.Began) || !stock.ObservedAt().After(x.Began) {
		return ErrRenewal
	}
	for _, l := range lanes {
		obs, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		if !ok || !obs.ObservedAt.After(x.Began) || !l.Commission.ObservedAt().After(x.Began) || l.Pool.Pool() != stock.Pool(l.Commission.Scope().PoolID).Pool() || !l.Pool.Pool().ObservedAt().After(x.Began) {
			return ErrRenewal
		}
	}
	return nil
}
func (records renewalRecords) rebootBaseline(tx *sql.Tx, p *DIRRenewalPlan, epoch int64) (int64, error) {
	r, ok, e := rebootRecord(tx)
	if e != nil || !ok {
		return epoch, e
	}
	if records.verify(r.Permit, r.Plan, r.At, true) != nil || p.Authority.Status != "fenced" || !p.Authority.GrantsPaused || p.Authority.LastOperationSeq != r.Plan.Authority.LastOperationSeq || !p.Authority.UpdatedAt.Equal(r.At) || p.Original.PayloadHash != r.Plan.Original.PayloadHash {
		return 0, ErrRenewal
	}
	var extra int64
	if tx.QueryRow("SELECT count(*) FROM audit WHERE sequence>? AND kind='reconciliation_started' AND request_key=''", r.Plan.LastAudit+1).Scan(&extra) != nil || p.LastAudit != r.Plan.LastAudit+1+extra || epoch != r.Plan.Reboot.Epoch+extra {
		return 0, ErrRenewal
	}
	p.Authority = r.Plan.Authority
	p.LastAudit = r.Plan.LastAudit
	return r.Plan.Reboot.Epoch, nil
}
func stopRebootIntake(tx *sql.Tx) error {
	c, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	for id, h := range c.Hosts {
		h.Mode = "disabled"
		h.Healthy = false
		// Preserve the last actual observation. The stored configuration
		// requires its timestamp, and only a new inventory can restore readiness.
		c.Hosts[id] = h
	}
	if validateConfig(c) != nil {
		return ErrRenewal
	}
	raw, e := json.Marshal(c)
	if e != nil {
		return e
	}
	_, e = tx.Exec("UPDATE metadata SET config=?,ready=0,nonce='',began_at='' WHERE id=1", raw)
	return e
}

func (p DIRRenewalPlan) HostReview(id string, b Tier1BirthScope) dircommission.HostCommissionRenewal {
	old, ok := p.Original.Spec.PendingBirthScope(id)
	if !ok {
		return dircommission.HostCommissionRenewal{}
	}
	r := dircommission.HostCommissionRenewal{
		PlanSHA256: p.Digest(), Lineage: p.Next.LineageID, Generation: p.NextGeneration, WriterLeaf: p.Next.WriterAuthorityID,
		Previous: dircommission.InitialHostCommission{Scope: old.Scope, BootID: old.BootID, ServerSPKI: old.CommissionerSPKI},
		Next:     dircommission.InitialHostCommission{Scope: b.Scope, BootID: b.BootID, ServerSPKI: b.CommissionerSPKI},
	}
	for _, pin := range p.Pins {
		if pin.Role == "observer/"+id {
			r.Previous.ObserverLeaf, r.Next.ObserverLeaf = pin.Previous, pin.Installed
		}
	}

	return r
}
func (p DIRRenewalPlan) hostProof(id string) (string, string) {
	b, ok := p.Next.PendingBirthScope(id)
	if !ok {
		return "", ""
	}
	r := p.HostReview(id, b)
	return fleetHash(r.Previous), r.RebootDigest()
}
