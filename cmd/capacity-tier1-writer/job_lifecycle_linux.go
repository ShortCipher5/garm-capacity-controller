//go:build linux

package main

import (
	"context"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

var errWriterJobLifecycle = errors.New("active Tier 1 writer requires exact lifecycle repository and owner enrollment")

const writerJobLifecycleInterval = 15 * time.Second
const writerJobLifecycleLookback = 24 * time.Hour

// Core Tier 1 lifecycle input. It opens the approved GitHub data reader only,
// not a demand poller, history directory, usage worker or dashboard.
type writerJobLifecycleConfig struct {
	GitHubConfig string                                 `json:"github_config"`
	Repositories []demandobserver.CIHealthRepositoryPin `json:"repositories"`
}

func (c writerJobLifecycleConfig) valid() bool {
	if c.GitHubConfig == "" || len(c.Repositories) == 0 || len(c.Repositories) > 100 {
		return false
	}
	ids := map[int64]bool{}
	repos := map[string]bool{}
	for _, pin := range c.Repositories {
		if pin.GarmID == "" || pin.GitHubID <= 0 || ids[pin.GitHubID] || repos[pin.GarmID] {
			return false
		}
		ids[pin.GitHubID], repos[pin.GarmID] = true, true
	}
	return true
}

func configuredWriterJobLifecycle(cfg writerServeConfig) (writerJobLifecycleConfig, error) {
	var picked writerJobLifecycleConfig
	if cfg.JobLifecycle != nil {
		picked = *cfg.JobLifecycle
	}
	if cfg.JobUsage != nil {
		old := writerJobLifecycleConfig{cfg.JobUsage.GitHubConfig, cfg.JobUsage.Repositories}
		if cfg.JobLifecycle == nil {
			picked = old
		} else if old.GitHubConfig != "" || len(old.Repositories) > 0 {
			if old.GitHubConfig != picked.GitHubConfig || len(old.Repositories) != len(picked.Repositories) {
				return writerJobLifecycleConfig{}, errWriterJobLifecycle
			}
			approved := make(map[demandobserver.CIHealthRepositoryPin]bool, len(picked.Repositories))
			for _, pin := range picked.Repositories {
				approved[pin] = true
			}
			for _, pin := range old.Repositories {
				if !approved[pin] {
					return writerJobLifecycleConfig{}, errWriterJobLifecycle
				}
				delete(approved, pin)
			}
			if len(approved) != 0 {
				return writerJobLifecycleConfig{}, errWriterJobLifecycle
			}
		}
	}
	if !picked.valid() {
		return writerJobLifecycleConfig{}, errWriterJobLifecycle
	}
	return picked, nil
}

type writerLifecycleRoute struct {
	scope   admission.Tier1ScopePin
	profile admission.BrokerPoolProfile
	host    writerHostConfig
	pin     admission.Tier1OwnerIdentityPin
}

func verifiedWriterLifecycleRoutes(cfg writerServeConfig, enrolled admission.Tier1ActivationSpec, profiles map[string]admission.BrokerPoolProfile, repositories []demandrepair.CIRepository) ([]writerLifecycleRoute, error) {
	if enrolled.ControllerID != cfg.Controller || len(enrolled.Scopes) == 0 {
		return nil, errWriterJobLifecycle
	}
	repos := map[string]string{}
	for _, r := range repositories {
		if r.GitHubID <= 0 || repos[r.GarmID] != "" {
			return nil, errWriterJobLifecycle
		}
		repos[r.GarmID] = "https://" + r.Host + "/" + r.Owner + "/" + r.Name
	}
	pins := map[string]admission.Tier1OwnerIdentityPin{}
	for _, pin := range enrolled.Owners {
		pins[pin.Host] = pin
	}
	routes := make([]writerLifecycleRoute, 0, len(enrolled.Scopes))
	covered := map[string]bool{}
	pools := map[string]bool{}
	for _, scope := range enrolled.Scopes {
		if scope.StorageBackend == nativeidentity.DirStorageBackend {
			continue
		}
		githubURL, selected := repos[scope.RepositoryID]
		pool, configured := cfg.Pools[scope.PoolID]
		profile, found := profiles[scope.PoolID]
		host, matched := pool.Hosts[scope.Host]
		pin, pinned := pins[scope.Host]
		if !selected || !configured || !found || !matched || !pinned || pools[scope.PoolID] || pool.GitHubURL != githubURL ||
			profile.Repository != scope.RepositoryID || profile.Authority != scope.Authority ||
			!isHex32(profile.SourceIdentity) || !isHex32(profile.PoolFingerprint) ||
			len(profile.Domains) != 1 || profile.Domains[0].Host != scope.Host ||
			profile.Domains[0].Sequence != pin.DomainBindingSequence || profile.Domains[0].DomainID != pin.DomainID ||
			profile.Domains[0].PolicyDigest != pin.PolicyDigest || host.DomainBindingSequence != pin.DomainBindingSequence ||
			host.OwnerClientLeaf != pin.OwnerClientLeaf || host.OwnerServerLeaf != pin.OwnerServerLeaf {
			return nil, errWriterJobLifecycle
		}
		pools[scope.PoolID] = true
		covered[scope.RepositoryID] = true
		routes = append(routes, writerLifecycleRoute{scope, profile, host, pin})
	}
	if len(routes) == 0 || len(covered) != len(repos) || len(pools) != len(cfg.Pools) {
		return nil, errWriterJobLifecycle
	}
	return routes, nil
}

func (r writerLifecycleRoute) owner(controller string) (jobobserver.Owner, error) {
	policy, err := nativeapi.NewPolicy(r.host.Policy)
	if err != nil || !policy.Protected() || policy.Controller() != controller || policy.Host() != r.scope.Host || policy.DomainID() != r.pin.DomainID || policy.Digest() != r.pin.PolicyDigest {
		return jobobserver.Owner{}, errWriterJobLifecycle
	}
	trust, err := securefiles.LoadTLS(r.host.OwnerTLS)
	if err != nil {
		return jobobserver.Owner{}, err
	}
	return jobobserver.Owner{Policy: policy, Connection: nativeidentity.Configuration{Endpoint: r.host.OwnerEndpoint, TLS: trust,
		OwnerClientLeaf: r.pin.OwnerClientLeaf, OwnerServerLeaf: r.pin.OwnerServerLeaf, DomainID: r.pin.DomainID, PolicyDigest: r.pin.PolicyDigest,
		ExpectedOwnerEpoch: r.host.ExpectedOwnerEpoch, ExpectedOwnerScope: r.host.ExpectedOwnerScope}}, nil
}

func openWriterLifecycleSource(c writerJobLifecycleConfig) (*demandobserver.CIHealthSource, error) {
	demand, err := demandobserver.Load(c.GitHubConfig)
	if err != nil {
		return nil, errWriterJobLifecycle
	}
	source, err := demandobserver.NewCIHealthSource(demand, demandobserver.CIHealthInput{Enabled: true, Repositories: c.Repositories})
	if err != nil {
		return nil, errWriterJobLifecycle
	}
	return source, nil
}

// startWriterJobLifecycle is the metrics-off bootstrap. Usage-enabled mode
// runs the same exact observer inside its lifecycle, never both pollers.
func startWriterJobLifecycle(parent context.Context, srv *tier1writer.Server, cfg writerServeConfig, input writerJobLifecycleConfig) (func(), error) {
	noop := func() {}
	store := srv.Store()
	active, authority, err := store.LookupTier1Activation(parent)
	if err != nil || authority.Status != "active" {
		return noop, errWriterJobLifecycle
	}
	source, err := openWriterLifecycleSource(input)
	if err != nil {
		return noop, err
	}
	ok := false
	defer func() {
		if !ok {
			source.Close()
		}
	}()
	profiles, err := store.CurrentBrokerPoolProfiles(parent)
	if err != nil {
		return noop, err
	}
	routes, err := verifiedWriterLifecycleRoutes(cfg, active.Spec, profiles, source.Repositories())
	if err != nil {
		return noop, err
	}
	owners := make([]jobobserver.Owner, 0, len(active.Spec.Owners))
	domains := map[string]bool{}
	for _, route := range routes {
		if domains[route.pin.DomainID] {
			continue
		}
		owner, err := route.owner(cfg.Controller)
		if err != nil {
			return noop, err
		}
		domains[route.pin.DomainID] = true
		owners = append(owners, owner)
	}
	observer, err := source.BindTier1JobObserver(store, authority.Generation, owners, writerJobLifecycleInterval, writerJobLifecycleLookback)
	if err != nil {
		return noop, err
	}
	stop, err := observer.StartBoundTier1(parent, authority.AuthorityID)
	if err != nil {
		return noop, err
	}
	ok = true
	return func() { stop(); source.Close() }, nil
}
