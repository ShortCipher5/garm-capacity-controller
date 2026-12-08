package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

var ErrSelectedExistingPool = errors.New("selected existing pool identity unavailable or ambiguous")

const (
	selectedExistingPoolMaxAge     = 5 * time.Second
	selectedExistingPoolAuditLimit = 65536
)

// SelectedExistingPoolPins comes from independently reviewed fixed
// configuration. Never accept it as request JSON or turn a name into these
// IDs. The exact profile sequence is the prior local selection; a later head
// with otherwise identical fields does not replace it.
type SelectedExistingPoolPins struct {
	AdmissionLineage, RepositoryID, StockSourceIdentity string
	ProfileSequence                                     int64
	Authority                                           StockProviderAuthority
	Domain                                              BrokerProfileDomain
	Host                                                HostBinding
}

// SelectedExistingPoolIdentity is a point-in-time local identity join. It is
// not a stock create/disable receipt, GitHub numeric repository/owner proof,
// route installation, native ownership, or an activation permit. A later
// preactivation check must independently join the original registration ACK
// and freshly authenticated GitHub and disabled-settings observations.
type SelectedExistingPoolIdentity struct {
	pins       SelectedExistingPoolPins
	store      *SQLiteStore
	observedAt time.Time
	expiresAt  time.Time // original observation age projected onto the local monotonic clock
}

// Matches checks the same reviewed selection, not current eligibility. It is
// false for a zero result. Host observation timestamps are not identity.
func (i SelectedExistingPoolIdentity) Matches(p SelectedExistingPoolPins) bool {
	return !i.observedAt.IsZero() &&
		i.pins.AdmissionLineage == p.AdmissionLineage && i.pins.RepositoryID == p.RepositoryID &&
		i.pins.StockSourceIdentity == p.StockSourceIdentity && i.pins.ProfileSequence == p.ProfileSequence &&
		i.pins.Authority == p.Authority && i.pins.Domain == p.Domain &&
		i.pins.Host.Sequence == p.Host.Sequence && i.pins.Host.Matches(p.Host)
}

// OriginalObservationCurrent is a lightweight refusal check for a consumer
// of this exact sealed observation. It binds the original open store, its
// original pathname/inode and its independent active lineage fingerprint,
// without opening a transaction or renewing the witness. A false result must
// stop additional reads; true is not current eligibility or a writer fence.
func (i SelectedExistingPoolIdentity) OriginalObservationCurrent(ctx context.Context) bool {
	s := i.store
	if s == nil || ctx == nil || ctx.Err() != nil || s.closed.Load() || s.poisoned.Load() ||
		s.RuntimeLineageFingerprint() != i.pins.AdmissionLineage || s.runtimePathCheck() != nil {
		return false
	}
	now := time.Now()
	return !s.closed.Load() && !s.poisoned.Load() && ctx.Err() == nil &&
		now.Before(i.expiresAt) && selectedPoolObservationCurrent(i.observedAt, now)
}

// ObservedAt is the start of the underlying authenticated stock read.
func (i SelectedExistingPoolIdentity) ObservedAt() time.Time { return i.observedAt }

func selectedPoolFingerprint(s string) bool {
	return bindingFingerprint(s) && s != strings.Repeat("0", 64)
}

func (p SelectedExistingPoolPins) valid() bool {
	return selectedPoolFingerprint(p.AdmissionLineage) && routeUUID(p.RepositoryID) &&
		selectedPoolFingerprint(p.StockSourceIdentity) && p.ProfileSequence > 0 &&
		routeUUID(p.Authority.Controller) && routeUUID(p.Authority.PoolID) &&
		bindingName(p.Authority.ProviderName) && selectedPoolFingerprint(p.Authority.ClientFingerprint) &&
		p.Domain.Sequence > 0 && p.Domain.HostBindingSequence > 0 && p.Domain.Host == p.Host.Host &&
		p.Domain.HostBindingSequence == p.Host.Sequence && selectedPoolFingerprint(p.Domain.DomainID) &&
		selectedPoolFingerprint(p.Domain.PolicyDigest) && validHostBinding(p.Host) &&
		selectedPoolFingerprint(p.Host.ServerKeyFingerprint) && selectedPoolFingerprint(p.Host.OriginFingerprint) &&
		selectedPoolFingerprint(p.Host.ScopeFingerprint)
}

func selectedPoolObservationCurrent(observed, now time.Time) bool {
	return !observed.IsZero() && !now.Before(observed) && now.Sub(observed) <= selectedExistingPoolMaxAge
}

// ReviewSelectedExistingPool ties a genuine managed-source observation to one
// exact, independently pinned local pool/profile/domain/host selection. It
// performs no network I/O or writes, doesn't take the writer connection, and
// reports no readiness or ownership of GitHub numeric IDs. Raw stock bearer
// observations do not authenticate a controller UUID and are refused.
// The before/after original path checks are ordinary replacement checks, not
// exclusive custody, rollback protection or a guarantee of future state.
func (s *SQLiteStore) ReviewSelectedExistingPool(ctx context.Context, p SelectedExistingPoolPins, seen stockidentity.Observation) (SelectedExistingPoolIdentity, error) {
	var none SelectedExistingPoolIdentity
	if s == nil || ctx == nil || ctx.Err() != nil || !p.valid() ||
		s.RuntimeLineageFingerprint() != p.AdmissionLineage || s.runtimePathCheck() != nil ||
		!seen.Valid() || seen.ControllerID() != p.Authority.Controller || seen.SourceIdentity() != p.StockSourceIdentity {
		return none, ErrSelectedExistingPool
	}
	stock := seen.Facts()
	if stock.Pool != p.Authority.PoolID || stock.Repository != p.RepositoryID || stock.Provider != p.Authority.ProviderName {
		return none, ErrSelectedExistingPool
	}
	start := time.Now()
	if !selectedPoolObservationCurrent(seen.ObservedAt(), start) {
		return none, ErrSelectedExistingPool
	}
	expires := start.Add(selectedExistingPoolMaxAge - start.Sub(seen.ObservedAt()))
	deadline := expires
	if limit, ok := ctx.Deadline(); ok && limit.Sub(start) < expires.Sub(start) {
		deadline = start.Add(limit.Sub(start))
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	current := func() bool {
		now := time.Now()
		return ctx.Err() == nil && now.Before(deadline) && selectedPoolObservationCurrent(seen.ObservedAt(), now)
	}
	if !current() {
		return none, ErrSelectedExistingPool
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		// The canonical profile validator scans audit in both directions.
		// Bound complete history; never silently truncate away ambiguity.
		var oversized bool
		if tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT sequence FROM audit ORDER BY sequence LIMIT 1 OFFSET ?)", selectedExistingPoolAuditLimit).Scan(&oversized) != nil || oversized || !current() {
			return ErrSelectedExistingPool
		}
		historyAmbiguous := false
		profiles, err := readBrokerPoolProfilesVisited(tx, nil, func(v BrokerPoolProfile) {
			authority := v.Authority
			switch {
			case v.Pool == p.Authority.PoolID:
				if v.Repository != p.RepositoryID {
					historyAmbiguous = true
				}
			case v.Repository == p.RepositoryID:
				// Siblings have their own pool UUID. No other change to
				// the owning authority is assumed safe for this narrow review.
				authority.PoolID = p.Authority.PoolID
			default:
				return
			}
			if authority != p.Authority || v.SourceIdentity != p.StockSourceIdentity {
				historyAmbiguous = true
			}
		})
		v, found := profiles[p.Authority.PoolID]
		if err != nil || !found || historyAmbiguous ||
			v.Sequence != p.ProfileSequence || v.Repository != p.RepositoryID || v.SourceIdentity != p.StockSourceIdentity ||
			v.Authority != p.Authority || v.PoolFingerprint != stock.Fingerprint() || !current() {
			return ErrSelectedExistingPool
		}
		domainSelected := false
		for _, d := range v.Domains {
			if d == p.Domain {
				domainSelected = true
			}
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil || !domainSelected || !contains(config.Pools[v.Pool].Hosts, p.Host.Host) {
			return ErrSelectedExistingPool
		}
		hosts, err := sqliteHostBindings(tx, config)
		bound, found := hosts[p.Host.Host]
		if err != nil || !found || bound.Sequence != p.Host.Sequence || !bound.Matches(p.Host) {
			return ErrSelectedExistingPool
		}
		var subject, kind string
		if tx.QueryRowContext(ctx, "SELECT kind,request_key FROM audit WHERE sequence=?", bound.Sequence).Scan(&kind, &subject) != nil ||
			kind != "host_identity_bound" || subject != bound.Host || !current() {
			return ErrSelectedExistingPool
		}
		return nil
	})
	if err != nil || s.runtimePathCheck() != nil || !current() {
		return none, ErrSelectedExistingPool
	}
	return SelectedExistingPoolIdentity{pins: p, store: s, observedAt: seen.ObservedAt(), expiresAt: expires}, nil
}
