package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

// retirementConfiguration supplies the observerless diagnostic source for
// already-recorded original intents. Production has no qualified observer:
// this configuration does not authorize new intent, reservation transitions,
// physical deletion, or capacity release.
type retirementConfiguration struct {
	// OneJobEphemeralPools declares the pools that run naturally exhausted
	// one-job ephemeral runners. The declaration only selects which evidence
	// boundary a held allocation reports first; it is not proof of job
	// settlement, teardown, storage reclamation or an independent writer fence.
	OneJobEphemeralPools []string `json:"one_job_ephemeral_pools,omitempty"`
}

func validateRetirement(c configuration) error {
	if c.Retirement == nil {
		if c.EnableRetirement {
			return gateway.ErrPolicy
		}
		return nil
	}
	if !c.EnableRetirement {
		return gateway.ErrPolicy
	}
	for _, pool := range c.Retirement.OneJobEphemeralPools {
		if _, ok := c.Pools[pool]; !ok {
			return gateway.ErrPolicy
		}
	}
	return nil
}

// buildRetirementSource constructs the observerless source only on explicit
// opt-in. Without it, Delete retains its original intent-only refusal.
func buildRetirementSource(c configuration, s *admission.SQLiteStore) (*gateway.RetirementSource, error) {
	if err := validateRetirement(c); err != nil {
		return nil, err
	}
	if c.Retirement == nil {
		return nil, nil
	}
	return gateway.NewRetirementSource(s, c.Retirement.OneJobEphemeralPools)
}
