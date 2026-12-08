//go:build linux

package gateway

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

var ErrSiteAssignments = errors.New("complete managed site assignments unavailable")

type ManagedAssignment struct {
	Pool, Provider, OwnerKind, Owner, OwnershipFingerprint string
}

type ManagedAssignments struct {
	Guard  string
	Epoch  uint64
	Source string
	Pools  []ManagedAssignment
}

type ManagedAssignmentReader interface {
	ObserveManagedAssignments(context.Context) (ManagedAssignments, error)
}

type SiteAssignment struct {
	Repository      string `json:"repository"`
	Pool            string `json:"pool"`
	Provider        string `json:"provider"`
	Group           string `json:"group"`
	ProfileRevision int64  `json:"profile_revision"`
	PoolIdentity    string `json:"pool_identity"`
}

type SiteAssignments struct {
	Guard       string           `json:"site_guard"`
	Epoch       uint64           `json:"site_epoch"`
	Host        string           `json:"host"`
	Source      string           `json:"source"`
	Owner       SiteOwner        `json:"owner"`
	Assignments []SiteAssignment `json:"assignments"`
}

type SiteOwner struct {
	Domain, Policy, Incarnation, Scope, NativeKey, NativeOrigin, NativeRoute, ClientLeaf, ServerLeaf string
	BindingRevision                                                                                  int64
}

// ReadInstalledSiteAssignments joins the entire managed provider snapshot to
// the routes used by the installed writer. It returns evidence for the roster
// controller, with no authority to activate a collector or make changes.
func (f *NativeStock) ReadInstalledSiteAssignments(ctx context.Context, act admission.Tier1ActivationRecord, source ManagedAssignmentReader) (SiteAssignments, error) {
	bad := SiteAssignments{}
	if f == nil || !f.installedCustody || ctx == nil || ctx.Err() != nil || source == nil || len(act.Spec.Owners) != 1 ||
		act.Spec.ControllerID != f.controller || len(act.Spec.Scopes) != len(f.pools) {
		return bad, ErrSiteAssignments
	}
	pin := act.Spec.Owners[0]
	before, err := source.ObserveManagedAssignments(ctx)
	if err != nil {
		return bad, ErrSiteAssignments
	}
	profiles, err := f.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		return bad, ErrSiteAssignments
	}
	hosts, err := f.retirementCustodyHosts(profiles)
	if err != nil || len(hosts) != 1 || hosts[pin.Host] == nil || hosts[pin.Host].VerifyInstalledRetirementCustody(ctx) != nil {
		return bad, ErrSiteAssignments
	}
	epoch, err := hosts[pin.Host].ObserveGrantOwnerEpoch(ctx)
	if err != nil || !epoch.Valid() {
		return bad, ErrSiteAssignments
	}
	owner, ok := siteOwner(pin, epoch.Record())
	if !ok {
		return bad, ErrSiteAssignments
	}
	after, err := source.ObserveManagedAssignments(ctx)
	if err != nil {
		return bad, ErrSiteAssignments
	}
	first, err := matchSiteAssignments(pin, act.Spec.Scopes, profiles, before)
	if err != nil {
		return bad, err
	}
	current, err := f.store.CurrentBrokerPoolProfiles(ctx)
	if err != nil {
		return bad, ErrSiteAssignments
	}
	last, err := matchSiteAssignments(pin, act.Spec.Scopes, current, after)
	if err != nil || before.Source != after.Source || before.Guard == "" || before.Epoch == 0 ||
		before.Guard != after.Guard || before.Epoch != after.Epoch || !slices.Equal(first, last) || ctx.Err() != nil {
		return bad, ErrSiteAssignments
	}
	return SiteAssignments{Host: pin.Host, Source: after.Source, Guard: after.Guard, Epoch: after.Epoch, Owner: owner, Assignments: last}, nil
}

func siteOwner(pin admission.Tier1OwnerIdentityPin, owner nativeidentity.OwnerEpochRecord) (SiteOwner, bool) {
	if !owner.Valid() || owner.DomainID != pin.DomainID || owner.PolicyDigest != pin.PolicyDigest ||
		owner.OwnerClientLeaf != pin.OwnerClientLeaf || owner.OwnerServerLeaf != pin.OwnerServerLeaf {
		return SiteOwner{}, false
	}
	return SiteOwner{Domain: owner.DomainID, Policy: owner.PolicyDigest, Incarnation: owner.Incarnation, Scope: owner.ScopeSHA256,
		NativeKey: owner.NativeServerKey, NativeOrigin: owner.NativeOrigin, NativeRoute: owner.NativeScope, ClientLeaf: owner.OwnerClientLeaf,
		ServerLeaf: owner.OwnerServerLeaf, BindingRevision: pin.DomainBindingSequence}, true
}

func matchSiteAssignments(pin admission.Tier1OwnerIdentityPin, scopes []admission.Tier1ScopePin, profiles map[string]admission.BrokerPoolProfile, observed ManagedAssignments) ([]SiteAssignment, error) {
	if len(scopes) == 0 || len(scopes) != len(observed.Pools) || observed.Source == "" {
		return nil, ErrSiteAssignments
	}
	pools := make(map[string]ManagedAssignment, len(observed.Pools))
	for _, pool := range observed.Pools {
		if _, dup := pools[pool.Pool]; dup {
			return nil, ErrSiteAssignments
		}
		pools[pool.Pool] = pool
	}
	out := make([]SiteAssignment, 0, len(scopes))
	for _, scope := range scopes {
		pool, found := pools[scope.PoolID]
		profile, enrolled := profiles[scope.PoolID]
		if !found || !enrolled || scope.Host != pin.Host || pool.OwnerKind != "repository" || pool.Owner != scope.RepositoryID ||
			pool.Provider != scope.Authority.ProviderName || profile.Authority != scope.Authority ||
			profile.Repository != scope.RepositoryID || profile.SourceIdentity != observed.Source || profile.Sequence <= 0 ||
			pool.OwnershipFingerprint == "" || pool.OwnershipFingerprint != profile.PoolFingerprint || len(profile.Domains) != 1 {
			return nil, ErrSiteAssignments
		}
		domain := profile.Domains[0]
		if domain.Host != pin.Host || domain.Sequence != pin.DomainBindingSequence || domain.DomainID != pin.DomainID || domain.PolicyDigest != pin.PolicyDigest {
			return nil, ErrSiteAssignments
		}
		delete(pools, scope.PoolID)
		out = append(out, SiteAssignment{scope.RepositoryID, scope.PoolID, scope.Authority.ProviderName, scope.GroupID, profile.Sequence, pool.OwnershipFingerprint})
	}
	slices.SortFunc(out, func(a, b SiteAssignment) int { return strings.Compare(a.Pool, b.Pool) })
	return out, nil
}
