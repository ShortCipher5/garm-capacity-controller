//go:build linux

package garmmanagement

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Tier2DormantPoolLinker is configured with an existing fixed original
// registration and disabled-stage reviewer. It has no pool write method,
// connects no new target and does not accept a client-provided observation.
type Tier2DormantPoolLinker struct {
	store    *admission.SQLiteStore
	reviewer *RepositoryPreactivationReviewer
	enrolled admission.Tier2LinkEnrollmentLookup
	target   admission.Tier2LinkEnrollmentRef
	provider string
}

// The reviewed route binds a specific provider to a specific enrolled
// connection. This is local scope selection, not proof that the remote
// provider is installed on that host or licensed to start anything there.
func NewTier2DormantPoolLinker(store *admission.SQLiteStore, reviewer *RepositoryPreactivationReviewer, enrolled admission.Tier2LinkEnrollmentLookup, target admission.Tier2LinkEnrollmentRef, provider string) (*Tier2DormantPoolLinker, error) {
	if store == nil || reviewer == nil || reviewer.manager == nil || enrolled == nil || target.ID == "" || target.HostID == "" || target.ConnectionID == "" || provider == "" {
		return nil, admission.ErrTier2LinkManual
	}
	return &Tier2DormantPoolLinker{store: store, reviewer: reviewer, enrolled: enrolled, target: target, provider: provider}, nil
}

// ReviewStockPins returns safe immutable pin material for a later explicit
// operator confirmation. It is neither proof for a write nor an activation
// ticket. Commit re-observes the same repository and disabled pool.
func (l *Tier2DormantPoolLinker) ReviewStockPins(ctx context.Context) (admission.Tier2LinkStockPins, error) {
	p, _, err := l.observe(ctx)
	return p, err
}

// ReviewStockObservation returns the exact disabled-pool pins and the
// independently observed stock time; it does not use the local receipt clock.
// The result remains a scoped observation, not placement or write authority.
func (l *Tier2DormantPoolLinker) ReviewStockObservation(ctx context.Context) (admission.Tier2LinkStockPins, time.Time, error) {
	return l.observe(ctx)
}

func (l *Tier2DormantPoolLinker) matchesLink(in admission.Tier2DormantPoolLinkRequest) bool {
	r := l.reviewer
	return in.Enrollment == l.target && in.Stock.ProviderName == l.provider &&
		in.Stock.RegistrationID == r.originRequestID && in.Stock.StageID == r.stage.RequestID &&
		in.Stock.RepositoryID == r.stage.RepositoryID && in.Stock.PoolID == r.stage.PoolID &&
		in.Stock.ForgeEndpoint == r.stage.ForgeEndpoint
}

// StageDormantGroup takes separately authenticated confirmation of the exact
// original local link and current reviewed group revision. The only possible
// effect is an inert local staging receipt. Fresh writes require the actual
// upstream disabled observation; historical exact retries need no source I/O.
func (l *Tier2DormantPoolLinker) StageDormantGroup(ctx context.Context, actor string, in admission.Tier2DormantGroupMembershipRequest) (admission.Tier2DormantGroupMembership, error) {
	var none admission.Tier2DormantGroupMembership
	if l == nil || l.store == nil || l.reviewer == nil || ctx == nil || ctx.Err() != nil || actor == "" {
		return none, admission.ErrTier2LinkManual
	}
	if actor != in.Link.Actor || !l.matchesLink(in.Link) {
		return none, admission.ErrTier2LinkConflict
	}
	if prior, found, err := l.store.LookupTier2DormantGroupMembership(ctx, in); err != nil || found {
		return prior, err
	}
	pins, observed, err := l.ReviewStockObservation(ctx)
	if err != nil {
		return none, err
	}
	if pins != in.Link.Stock {
		return none, admission.ErrTier2LinkConflict
	}
	return l.store.StageTier2DormantGroupMembership(ctx, in, observed)
}

// Commit takes actor from the authenticated admin boundary; JSON may not
// impersonate the actor. Identical retries can read historical acknowledgment
// without contacting GARM, but no historical result attests current state.
func (l *Tier2DormantPoolLinker) Commit(ctx context.Context, actor string, in admission.Tier2DormantPoolLinkRequest) (admission.Tier2DormantPoolLink, error) {
	if l == nil || l.store == nil || l.reviewer == nil || ctx == nil || ctx.Err() != nil || actor == "" || in.Actor != "" {
		return admission.Tier2DormantPoolLink{}, admission.ErrTier2LinkManual
	}
	in.Actor = actor
	if !l.matchesLink(in) {
		return admission.Tier2DormantPoolLink{}, admission.ErrTier2LinkConflict
	}
	if previous, found, err := l.store.LookupTier2DormantPoolLink(ctx, in); err != nil || found {
		return previous, err
	}
	pins, observed, err := l.observe(ctx)
	if err != nil {
		return admission.Tier2DormantPoolLink{}, err
	}
	if pins != in.Stock {
		return admission.Tier2DormantPoolLink{}, admission.ErrTier2LinkConflict
	}
	return l.store.CommitTier2DormantPoolLink(ctx, in, observed, l.enrolled)
}

func (l *Tier2DormantPoolLinker) observe(ctx context.Context) (admission.Tier2LinkStockPins, time.Time, error) {
	var empty admission.Tier2LinkStockPins
	if l == nil || l.reviewer == nil || ctx == nil || ctx.Err() != nil {
		return empty, time.Time{}, admission.ErrTier2LinkManual
	}
	r := l.reviewer
	if !r.inFlight.CompareAndSwap(false, true) {
		return empty, time.Time{}, admission.ErrTier2LinkManual
	}
	defer r.inFlight.Store(false)
	v, err := r.manager.reviewOriginalRepositoryPreactivation(ctx, r.originRequestID, nil, r.stage, r.github)
	// Original once-acknowledged repository and exact captured pool
	// creation are required. An unacknowledged or legacy/pinned-existing
	// pool is a manual case; a matching mutable setting does not adopt it.
	if err != nil || v.Pool.ProviderName != l.provider || v.Pool.Enabled || v.Pool.MinIdleRunners != 0 ||
		v.Pool.Generation == 0 || v.GitHubID <= 0 || v.GitHubOwnerID <= 0 {
		return empty, time.Time{}, admission.ErrTier2LinkManual
	}
	return admission.Tier2LinkStockPins{
		RegistrationID: v.OriginRequestID, StageID: v.Pool.RequestID,
		RepositoryID: v.Pool.RepositoryID, PoolID: v.Pool.PoolID,
		ProviderName: v.Pool.ProviderName, ForgeEndpoint: v.Pool.ForgeEndpointName,
		ManagementIdentity: v.Pool.ManagementIdentity, JournalLineage: v.Pool.JournalLineage,
		GitHubSource: v.GitHubSource, PoolFingerprint: v.Pool.PoolFingerprint,
		SpecFingerprint: v.Pool.SpecFingerprint, PoolGeneration: v.Pool.Generation,
		GitHubRepositoryID: v.GitHubID, GitHubOwnerID: v.GitHubOwnerID,
	}, v.Pool.ObservedAt, nil
}
