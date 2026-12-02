package garmmanagement

import (
	"context"
	"strings"
	"time"
	"unicode"
)

// DisabledPoolStageScope is operator configuration, never request input.
// It selects one prior GARM pool-creation receipt, not a GitHub registration.
type DisabledPoolStageScope struct {
	RequestID     string `json:"request_id"`
	RepositoryID  string `json:"repository_id"`
	PoolID        string `json:"pool_id"`
	ForgeEndpoint string `json:"forge_endpoint"`
}

func (s DisabledPoolStageScope) Valid() bool {
	for _, id := range []string{s.RequestID, s.RepositoryID, s.PoolID} {
		if !validUUID(id) || id == "00000000-0000-0000-0000-000000000000" {
			return false
		}
	}
	return s.ForgeEndpoint != "" && len(s.ForgeEndpoint) <= 256 &&
		strings.TrimSpace(s.ForgeEndpoint) == s.ForgeEndpoint && strings.IndexFunc(s.ForgeEndpoint, unicode.IsControl) < 0
}

// DisabledPoolStageReview is a bounded diagnostic, not GitHub registration,
// admission, a receipt for an ambiguous write, or authority to activate.
type DisabledPoolStageReview struct {
	RequestID         string    `json:"request_id"`
	RepositoryID      string    `json:"repository_id"`
	PoolID            string    `json:"pool_id"`
	ProviderName      string    `json:"provider_name"`
	ForgeEndpoint     string    `json:"forge_endpoint"`
	Protocol          string    `json:"protocol"`
	PoolFingerprint   string    `json:"pool_fingerprint"`
	SpecFingerprint   string    `json:"spec_fingerprint"`
	ObservedAt        time.Time `json:"observed_at"`
	PoolDisabled      bool      `json:"pool_disabled"`
	ActivationAllowed bool      `json:"activation_allowed"`
}

// ReviewDisabledPoolStage consumes the existing canonical journal + live GET
// validation. It does not create or settle a stage or write an admission route.
func (m *Manager) ReviewDisabledPoolStage(ctx context.Context, scope DisabledPoolStageScope) (DisabledPoolStageReview, error) {
	if m == nil || ctx == nil || !scope.Valid() {
		return DisabledPoolStageReview{}, ErrStagedPoolObservation
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	facts, err := m.confirmedDisabledPool(ctx, scope.RequestID, &scope)
	if err != nil {
		return DisabledPoolStageReview{}, ErrStagedPoolObservation
	}
	return DisabledPoolStageReview{
		RequestID: facts.RequestID, RepositoryID: facts.RepositoryID, PoolID: facts.PoolID,
		ProviderName: facts.ProviderName, ForgeEndpoint: facts.ForgeEndpointName, Protocol: facts.Protocol,
		PoolFingerprint: facts.PoolFingerprint, SpecFingerprint: facts.SpecFingerprint, ObservedAt: facts.ObservedAt,
		PoolDisabled: true,
	}, nil
}
