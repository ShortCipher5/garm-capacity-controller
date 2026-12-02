package garmapi

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// DisabledPoolObservation is a fresh, restricted API observation only. It is
// NOT registration, an enable permit, an external writer fence or physical proof.
type DisabledPoolObservation struct {
	Pool              ManagedPool
	ForgeEndpointName string
	ObservedAt        time.Time
}

// ObserveDisabledRepoPool is a trusted-server transport primitive. Its caller
// MUST derive the exact UUID/spec from a confirmed independently bound journal,
// not caller JSON/list similarity. It adds no write scope, reconstructs no POST
// receipt and does not itself attest journal confirmation. Never expose it as a
// raw browser endpoint. It works with AllowWrites:false; the supplied token
// must independently authorize the GET. No upstream permission is granted.
func (m *ManagementClient) ObserveDisabledRepoPool(ctx context.Context, repositoryID, poolID string, spec DisabledPoolSpec) (DisabledPoolObservation, error) {
	return m.ObserveDisabledRepoPoolBeforeSource(ctx, repositoryID, poolID, spec, nil)
}

// ObserveDisabledRepoPoolBeforeSource adds an optional trusted local refusal
// check after the transport lock and normal scope validation. It can only
// prevent the same fixed read, never change its destination or authority.
func (m *ManagementClient) ObserveDisabledRepoPoolBeforeSource(ctx context.Context, repositoryID, poolID string, spec DisabledPoolSpec, beforeSource func() bool) (DisabledPoolObservation, error) {
	if !m.mu.lockContext(ctx) {
		return DisabledPoolObservation{}, ErrManagement
	}
	defer m.mu.Unlock()
	return m.observeDisabledRepoPoolLocked(ctx, repositoryID, poolID, spec, beforeSource)
}

// ObserveRegisteredStockDisabledRepoPool uses the exact v0.2.2 registration
// verifier and an exact disabled pool GET under its controller bracket. The
// caller must have independently pinned repository/pool identity, prior
// settings and the original repository ACK; a GET cannot mint either ACK.
func (m *ManagementClient) ObserveRegisteredStockDisabledRepoPool(ctx context.Context, s StockRegistrationReadbackScope, poolID string, spec DisabledPoolSpec, guard func() bool) (DisabledPoolObservation, error) {
	canonical, err := CanonicalDisabledPoolSpec(spec)
	if err != nil || canonical.TemplateID == 0 || !managementID(poolID) ||
		poolID == "00000000-0000-0000-0000-000000000000" || !m.PermitsStockRegistrationReadback(s.RepositoryID) ||
		!m.client.providers[canonical.ProviderName] {
		return DisabledPoolObservation{}, ErrManagementUnsafe
	}
	var observed DisabledPoolObservation
	err = m.verifyStockRegistrationReadback(ctx, s, guard, func() error {
		var err error
		observed, err = m.observeDisabledRepoPoolLocked(ctx, s.RepositoryID, poolID, canonical, guard)
		if err == nil && observed.ForgeEndpointName != s.ForgeEndpoint {
			err = ErrManagementUnsafe
		}
		return err
	})
	if err != nil {
		return DisabledPoolObservation{}, err
	}
	return observed, nil
}

func (m *ManagementClient) observeDisabledRepoPoolLocked(ctx context.Context, repositoryID, poolID string, spec DisabledPoolSpec, beforeSource func() bool) (DisabledPoolObservation, error) {
	canonical, err := CanonicalDisabledPoolSpec(spec)
	if err != nil || !m.repositories[repositoryID] || !managementID(poolID) || !m.client.providers[canonical.ProviderName] {
		return DisabledPoolObservation{}, ErrManagementUnsafe
	}
	// Timestamp the read start, not response completion: a delayed source must
	// not turn an old snapshot into apparently fresh registration evidence.
	observedAt := time.Now().UTC()
	fields, err := m.exchangeBeforeSource(ctx, http.MethodGet, "/repositories/"+url.PathEscape(repositoryID)+"/pools/"+url.PathEscape(poolID), nil, beforeSource)
	if err != nil {
		return DisabledPoolObservation{}, ErrManagement
	}
	if !preparationAliases(fields, []string{"endpoint", "github-runner-group"}) {
		return DisabledPoolObservation{}, ErrManagement
	}
	endpoint, err := row(fields["endpoint"])
	if err != nil || !preparationAliases(endpoint, []string{"name"}) {
		return DisabledPoolObservation{}, ErrManagement
	}
	name, err := textField(endpoint, "name", true)
	if err != nil || !boundedSettingText(name, 256) || strings.TrimSpace(name) != name {
		return DisabledPoolObservation{}, ErrManagement
	}
	pool, err := m.verifyDisabledPool(fields, poolID, repositoryID, canonical)
	if err != nil {
		return DisabledPoolObservation{}, ErrManagement
	}
	if ctx.Err() != nil {
		return DisabledPoolObservation{}, ErrManagement
	}
	return DisabledPoolObservation{Pool: pool, ForgeEndpointName: name, ObservedAt: observedAt}, nil
}
