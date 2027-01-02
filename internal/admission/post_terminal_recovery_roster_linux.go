//go:build linux

package admission

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
)

// A post-terminal roster supplement is not an amended plan or inventory
// configuration. It belongs exclusively to the narrowly scoped v3 continuation
// after the exact original floors and successor journals are already installed.
// A fresh independent review and a distinct owner permit bind this extra
// evidence to the original signed plan and actual original ledger identities.
func validRecoveryRosterReview(p DIRRenewalPlan, r PostTerminalContinuationReview) bool {
	g := r.RecoveryRoster
	if r.Version != PostTerminalRecoveryRosterReviewVersion {
		return g == nil
	}
	if g == nil || g.Validate() != nil || p.PostTerminal == nil ||
		p.PostTerminalHeldGateway == nil || r.FreshHeldGateway.Version != PostTerminalHeldGatewayReviewVersion ||
		g.PlanSHA256 != p.Digest() || g.InstallationSHA256 != p.InstallationSHA ||
		g.LineageID != p.Next.LineageID || g.Host != p.PostTerminalHeldGateway.Host ||
		g.BootID != p.PostTerminalHeldGateway.BootID ||
		g.ApplierLedgerDevice != p.PostTerminal.LedgerDevice || g.ApplierLedgerInode != p.PostTerminal.LedgerInode ||
		g.ApplierIdentityDevice != p.PostTerminal.IdentityDevice || g.ApplierIdentityInode != p.PostTerminal.IdentityInode ||
		r.CentralFloorSHA256 != p.Digest() || g.EvidenceSHA256 == r.EvidenceSHA256 {
		return false
	}
	b, ok := p.Next.PendingBirthScope(g.PoolID)
	if !ok || b.Scope.Host != g.Host || b.Scope.HostIdentitySHA256 != g.HostIdentitySHA256 ||
		b.BootID != g.BootID || p.HostReview(g.PoolID, b).Digest() != g.HostReviewSHA256 {
		return false
	}
	seen := map[string]bool{r.EvidenceSHA256: true, g.EvidenceSHA256: true}
	valid, _ := continuationHostStates(p, r.HostStates, true, seen)
	return valid
}

// PostTerminalRecoveryAuthorization is held on the colocated inventory host
// separately from the unchanged installed reader configuration. The original
// plan is trusted only after the host verifies its permanent local floor and
// successor against the exact host review derived from that plan.
type PostTerminalRecoveryAuthorization struct {
	Plan   DIRRenewalPlan                 `json:"plan"`
	Review PostTerminalContinuationReview `json:"review"`
	Permit PostTerminalContinuationPermit `json:"permit"`
}

func (a PostTerminalRecoveryAuthorization) Valid(now time.Time) bool {
	return a.Review.Version == PostTerminalRecoveryRosterReviewVersion &&
		continuationPermitValid(a.Plan, a.Review, a.Permit, now, now)
}

// The colocated inventory host also holds the central platform marker.
// Never trust a caller's claimed floor when the real local marker differs.
func (a PostTerminalRecoveryAuthorization) LocalCentralFloorMatches() bool {
	f, e := renewalAnchor(a.Plan.Next.LineageID)
	s, se := renewalSeal(a.Plan.Next.LineageID)
	return e == nil && se == nil && f == a.Plan.Digest() && s == ""
}

func (a PostTerminalRecoveryAuthorization) Graph(now time.Time) (*dirroster.Graph, bool) {
	if !a.Valid(now) {
		return nil, false
	}
	return a.Review.RecoveryRoster, true
}

// RecoveryInventoryReceipt retains the native challenge-bound B inventory
// result after the independently signed live witness. The existing audit
// transaction seals these bytes with the immutable plan and witness.
type RecoveryInventoryReceipt struct {
	Host                     string                  `json:"host"`
	RosterSHA256             string                  `json:"roster_sha256"`
	ProcessSHA256            string                  `json:"process_sha256"`
	PhysicalEvidenceSHA256   string                  `json:"physical_evidence_sha256"`
	CommissionEvidenceSHA256 string                  `json:"commission_evidence_sha256"`
	PreflightSHA256          string                  `json:"preflight_sha256"`
	StockGeneration          string                  `json:"stock_generation"`
	StockNonce               string                  `json:"stock_nonce_hex"`
	StockEvidenceSHA256      string                  `json:"stock_evidence_sha256"`
	ObservedAt               time.Time               `json:"observed_at"`
	Lanes                    []RecoveryLanePreflight `json:"lanes"`
	StockObserved            time.Time               `json:"stock_observed_at"`
}

func recoveryGraph(w DIRRenewalWitness) *dirroster.Graph {
	if w.PostTerminalContinuation != nil {
		return w.PostTerminalContinuation.Review.RecoveryRoster
	}
	return nil
}

func (p DIRRenewalPlan) recoveryInventory(w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, at time.Time) (*RecoveryInventoryReceipt, bool) {
	graph := recoveryGraph(w)
	if graph != nil {
		pre := w.PostTerminalContinuation.RecoveryPreflight
		if pre == nil || stock.RecoveryGeneration() != graph.StockGeneration ||
			!nonZeroDigest(stock.RecoveryNonce()) || stock.RecoveryNonce() == pre.StockNonce || !nonZeroDigest(stock.EvidenceSHA256()) {
			return nil, false
		}
	}
	var result *RecoveryInventoryReceipt
	var actual []RecoveryLanePreflight
	for _, l := range lanes {
		o, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		if !ok {
			return nil, false
		}
		if graph != nil {
			actual = append(actual, RecoveryLanePreflight{PoolID: l.Commission.Scope().PoolID, Host: o.Host, BootID: o.BootID, CommissionObserved: l.Commission.ObservedAt(), PhysicalObserved: o.ObservedAt, RosterSHA256: o.RecoveryRosterSHA256, ProcessSHA256: o.RecoveryProcessSHA256, PhysicalEvidenceSHA256: l.Physical.EvidenceSHA256(), CommissionEvidenceSHA256: l.Commission.EvidenceSHA256()})
		}
		if graph != nil && o.Host == graph.Host {
			if result != nil || o.BootID != graph.BootID || o.HostIdentitySHA256 != graph.HostIdentitySHA256 ||
				o.RecoveryRosterSHA256 != graph.Digest() || !nonZeroDigest(o.RecoveryProcessSHA256) ||
				!o.ObservedAt.After(time.Unix(w.Observed, 0)) || !freshBirth(at, o.ObservedAt) {
				return nil, false
			}
			pre := w.PostTerminalContinuation.RecoveryPreflight
			if pre == nil || !nonZeroDigest(l.Physical.EvidenceSHA256()) || !nonZeroDigest(l.Commission.EvidenceSHA256()) {
				return nil, false
			}
			// The pinned clients generated another fresh challenge: never
			// accept replay of the actual pre-witness physical/commission reply.
			for _, prior := range pre.Lanes {
				if prior.PoolID == graph.PoolID && (prior.PhysicalEvidenceSHA256 == l.Physical.EvidenceSHA256() || prior.CommissionEvidenceSHA256 == l.Commission.EvidenceSHA256()) {
					return nil, false
				}
			}
			result = &RecoveryInventoryReceipt{Host: o.Host, RosterSHA256: o.RecoveryRosterSHA256, ProcessSHA256: o.RecoveryProcessSHA256, ObservedAt: o.ObservedAt,
				PhysicalEvidenceSHA256: l.Physical.EvidenceSHA256(), CommissionEvidenceSHA256: l.Commission.EvidenceSHA256(), PreflightSHA256: pre.Digest(), StockGeneration: stock.RecoveryGeneration(), StockNonce: stock.RecoveryNonce(), StockEvidenceSHA256: stock.EvidenceSHA256()}
		} else if o.RecoveryRosterSHA256 != "" || o.RecoveryProcessSHA256 != "" {
			return nil, false
		}
	}
	if result != nil {
		sort.Slice(actual, func(i, j int) bool { return actual[i].PoolID < actual[j].PoolID })
		result.Lanes, result.StockObserved = actual, stock.ObservedAt()
		if !(DIRRenewalReceipt{Plan: p, Witness: w, Applied: at, RecoveryInventory: result}).validRecoveryInventoryReceipt() {
			return nil, false
		}
	}
	return result, (graph != nil) == (result != nil)
}

func (r DIRRenewalReceipt) validRecoveryInventoryReceipt() bool {
	g := recoveryGraph(r.Witness)
	v := r.RecoveryInventory
	if g == nil {
		return v == nil
	}
	pre := r.Witness.PostTerminalContinuation.RecoveryPreflight
	if pre == nil || v == nil || v.Host != g.Host || v.RosterSHA256 != g.Digest() ||
		!nonZeroDigest(v.ProcessSHA256) || v.ProcessSHA256 == v.RosterSHA256 ||
		v.PreflightSHA256 != pre.Digest() || v.StockGeneration != g.StockGeneration ||
		!nonZeroDigest(v.StockNonce) || v.StockNonce == pre.StockNonce || !nonZeroDigest(v.StockEvidenceSHA256) {
		return false
	}
	// Revalidate the recorded five live routes against the same pinned plan
	// and the real final witness, separately from the signed preflight.
	actual := PostTerminalRecoveryPreflight{Version: "post-terminal-roster-native-preflight/v1", PlanSHA256: r.Plan.Digest(), RosterSHA256: g.Digest(), Started: time.Unix(r.Witness.Observed, 0), Completed: r.Applied, Lanes: v.Lanes, StockObserved: v.StockObserved, StockEvidenceSHA256: v.StockEvidenceSHA256, StockGeneration: v.StockGeneration, StockNonce: v.StockNonce, Nonce: v.StockNonce}
	if !actual.valid(r.Plan, g, r.Applied) || !actual.StockObserved.After(actual.Started) || len(pre.Lanes) != len(v.Lanes) {
		return false
	}
	for i, l := range v.Lanes {
		if l.PoolID != pre.Lanes[i].PoolID || l.CommissionEvidenceSHA256 == pre.Lanes[i].CommissionEvidenceSHA256 ||
			l.PhysicalEvidenceSHA256 == pre.Lanes[i].PhysicalEvidenceSHA256 || !l.CommissionObserved.After(actual.Started) || !l.PhysicalObserved.After(actual.Started) {
			return false
		}
		if l.PoolID == g.PoolID && (v.ProcessSHA256 != l.ProcessSHA256 || !v.ObservedAt.Equal(l.PhysicalObserved) ||
			v.PhysicalEvidenceSHA256 != l.PhysicalEvidenceSHA256 || v.CommissionEvidenceSHA256 != l.CommissionEvidenceSHA256) {
			return false
		}
	}
	return true
}

// RecoveryLanePreflight records the exact successful paired route probes (the
// original pinned commissioners and inventory readers). The managed stock
// probe is shared and separately timed. No fixture or cached result qualifies.
type RecoveryLanePreflight struct {
	PoolID                   string    `json:"pool_id"`
	Host                     string    `json:"host"`
	BootID                   string    `json:"boot_id"`
	CommissionObserved       time.Time `json:"commission_observed_at"`
	PhysicalObserved         time.Time `json:"physical_observed_at"`
	RosterSHA256             string    `json:"roster_sha256,omitempty"`
	ProcessSHA256            string    `json:"process_sha256,omitempty"`
	PhysicalEvidenceSHA256   string    `json:"physical_evidence_sha256"`
	CommissionEvidenceSHA256 string    `json:"commission_evidence_sha256"`
}

type PostTerminalRecoveryPreflight struct {
	Version             string                  `json:"version"`
	PlanSHA256          string                  `json:"plan_sha256"`
	RosterSHA256        string                  `json:"roster_sha256"`
	Started             time.Time               `json:"started_at"`
	Completed           time.Time               `json:"completed_at"`
	Lanes               []RecoveryLanePreflight `json:"lanes"`
	StockObserved       time.Time               `json:"stock_observed_at"`
	StockEvidenceSHA256 string                  `json:"stock_evidence_sha256"`
	StockGeneration     string                  `json:"stock_generation"`
	StockNonce          string                  `json:"stock_nonce_hex"`
	Nonce               string                  `json:"nonce_hex"`
}

func (r *PostTerminalRecoveryPreflight) Digest() string {
	if r == nil {
		return ""
	}
	b, err := json.Marshal(r)
	if err != nil {
		return ""
	}
	return evidenceDigest(append([]byte("garm-post-terminal-roster-native-preflight/v1\x00"), b...))
}

func (r *PostTerminalRecoveryPreflight) valid(p DIRRenewalPlan, g *dirroster.Graph, observed time.Time) bool {
	if g == nil {
		return r == nil
	}
	if r == nil || r.Version != "post-terminal-roster-native-preflight/v1" ||
		r.PlanSHA256 != p.Digest() || r.RosterSHA256 != g.Digest() || !nonZeroDigest(r.Nonce) || !nonZeroDigest(r.StockEvidenceSHA256) || r.StockGeneration != g.StockGeneration || !nonZeroDigest(r.StockNonce) || r.Started.IsZero() ||
		r.Completed.Before(r.Started) || r.Completed.Sub(r.Started) > 30*time.Second ||
		!freshBirth(observed, time.Unix(r.Completed.Unix(), 0)) || len(r.Lanes) != 2 {
		return false
	}
	inWindow := func(at time.Time) bool { return !at.Before(r.Started) && !at.After(r.Completed) }
	if !inWindow(r.StockObserved) {
		return false
	}
	prev := ""
	for _, l := range r.Lanes {
		b, ok := p.Next.PendingBirthScope(l.PoolID)
		if !ok || l.PoolID <= prev || l.Host != b.Scope.Host || l.BootID != b.BootID ||
			!inWindow(l.CommissionObserved) || !inWindow(l.PhysicalObserved) || !nonZeroDigest(l.PhysicalEvidenceSHA256) || !nonZeroDigest(l.CommissionEvidenceSHA256) ||
			l.PhysicalObserved.Before(l.CommissionObserved) || r.StockObserved.Before(l.PhysicalObserved) {
			return false
		}
		if l.PoolID == g.PoolID {
			if l.RosterSHA256 != g.Digest() || !nonZeroDigest(l.ProcessSHA256) || l.ProcessSHA256 == l.RosterSHA256 {
				return false
			}
		} else if l.RosterSHA256 != "" || l.ProcessSHA256 != "" {
			return false
		}
		prev = l.PoolID
	}
	return true
}

// MeasurePostTerminalRecoveryPreflight constructs evidence exclusively from
// five authenticated live probes. The native applier must then retain this
// value and compare it byte-for-byte with the final independent witness,
// rather than accepting another caller-created or older receipt.
func MeasurePostTerminalRecoveryPreflight(a PostTerminalRecoveryAuthorization, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, started, completed time.Time) (PostTerminalRecoveryPreflight, error) {
	var r PostTerminalRecoveryPreflight
	g, ok := a.Graph(completed)
	p := a.Plan
	if !ok || !a.Valid(started) || p.verifyEmpty(lanes, stock, completed) != nil ||
		started.IsZero() || completed.Before(started) || completed.Sub(started) > 30*time.Second {
		return r, ErrRenewal
	}
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return r, ErrRenewal
	}
	r = PostTerminalRecoveryPreflight{Nonce: hex.EncodeToString(nonce[:]), StockEvidenceSHA256: stock.EvidenceSHA256(), StockGeneration: stock.RecoveryGeneration(), StockNonce: stock.RecoveryNonce(), Version: "post-terminal-roster-native-preflight/v1", PlanSHA256: p.Digest(), RosterSHA256: g.Digest(), Started: started, Completed: completed, StockObserved: stock.ObservedAt()}
	for _, l := range lanes {
		o, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		if !ok {
			return PostTerminalRecoveryPreflight{}, ErrRenewal
		}
		r.Lanes = append(r.Lanes, RecoveryLanePreflight{PoolID: l.Commission.Scope().PoolID, Host: o.Host, BootID: o.BootID, CommissionObserved: l.Commission.ObservedAt(), PhysicalObserved: o.ObservedAt, RosterSHA256: o.RecoveryRosterSHA256, ProcessSHA256: o.RecoveryProcessSHA256, PhysicalEvidenceSHA256: l.Physical.EvidenceSHA256(), CommissionEvidenceSHA256: l.Commission.EvidenceSHA256()})
	}
	sort.Slice(r.Lanes, func(i, j int) bool { return r.Lanes[i].PoolID < r.Lanes[j].PoolID })
	if !r.valid(p, g, completed) {
		return PostTerminalRecoveryPreflight{}, ErrRenewal
	}
	return r, nil
}

// A candidate can be checked before any irreversible floor without pretending
// that the successor TLS and journal have already been installed. This
// narrow structural check authorizes nothing.
func (p DIRRenewalPlan) ValidPostTerminalPreFloorRoster(g dirroster.Graph) bool {
	if g.Validate() != nil || p.PostTerminalHeldGateway == nil || p.PostTerminal == nil ||
		g.Host != p.PostTerminalHeldGateway.Host || g.BootID != p.PostTerminalHeldGateway.BootID ||
		g.PlanSHA256 != p.Digest() || g.InstallationSHA256 != p.InstallationSHA || g.LineageID != p.Next.LineageID ||
		g.ApplierLedgerDevice != p.PostTerminal.LedgerDevice || g.ApplierLedgerInode != p.PostTerminal.LedgerInode ||
		g.ApplierIdentityDevice != p.PostTerminal.IdentityDevice || g.ApplierIdentityInode != p.PostTerminal.IdentityInode {
		return false
	}
	b, ok := p.Next.PendingBirthScope(g.PoolID)
	return ok && b.Scope.Host == g.Host && b.Scope.HostIdentitySHA256 == g.HostIdentitySHA256 &&
		b.BootID == g.BootID && p.HostReview(g.PoolID, b).Digest() == g.HostReviewSHA256
}
func (p DIRRenewalPlan) PostTerminalPreFloorAbsent() bool {
	if p.PostTerminal == nil {
		return false
	}
	f, e := renewalAnchor(p.Next.LineageID)
	s, se := renewalSeal(p.Next.LineageID)
	return e == nil && se == nil && f == "" && s == ""
}

type PostTerminalOriginalRehearsal struct {
	Started             time.Time               `json:"started_at"`
	Completed           time.Time               `json:"completed_at"`
	StockObserved       time.Time               `json:"stock_observed_at"`
	StockEvidenceSHA256 string                  `json:"stock_evidence_sha256"`
	Lanes               []RecoveryLanePreflight `json:"lanes"`
}

func (p DIRRenewalPlan) MeasurePostTerminalOriginalRehearsal(lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory, started, completed time.Time) (PostTerminalOriginalRehearsal, error) {
	var r PostTerminalOriginalRehearsal
	if !p.PostTerminalPreFloorAbsent() || started.IsZero() || completed.Before(started) || completed.Sub(started) > 30*time.Second {
		return r, ErrRenewal
	}
	// Verify retained original scope and leaf identities, not hypothetical
	// successor roles. Both generations use the original managed source.
	old := p
	old.Next = p.Original.Spec
	old.Pins = append([]RenewalPin(nil), p.Pins...)
	for i := range old.Pins {
		old.Pins[i].Installed = old.Pins[i].Previous
	}
	if old.verifyEmpty(lanes, stock, completed) != nil || !nonZeroDigest(stock.EvidenceSHA256()) || stock.ObservedAt().Before(started) {
		return r, ErrRenewal
	}
	r = PostTerminalOriginalRehearsal{Started: started, Completed: completed, StockObserved: stock.ObservedAt(), StockEvidenceSHA256: stock.EvidenceSHA256()}
	for _, l := range lanes {
		o, ok := l.Physical.BoundTo(l.PhysicalEndpoint, l.PhysicalServerSPKI)
		if !ok || o.RecoveryRosterSHA256 != "" || o.RecoveryProcessSHA256 != "" || o.ObservedAt.Before(started) ||
			l.Commission.ObservedAt().Before(started) || !nonZeroDigest(l.Physical.EvidenceSHA256()) || !nonZeroDigest(l.Commission.EvidenceSHA256()) {
			return PostTerminalOriginalRehearsal{}, ErrRenewal
		}
		r.Lanes = append(r.Lanes, RecoveryLanePreflight{PoolID: l.Commission.Scope().PoolID, Host: o.Host, BootID: o.BootID, CommissionObserved: l.Commission.ObservedAt(), PhysicalObserved: o.ObservedAt, PhysicalEvidenceSHA256: l.Physical.EvidenceSHA256(), CommissionEvidenceSHA256: l.Commission.EvidenceSHA256()})
	}
	return r, nil
}
