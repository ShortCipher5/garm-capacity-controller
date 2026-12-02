package main

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

// retirementConfiguration wires the trusted retirement source into the guarded
// stock Incus provider. It never enables a destructive backend call or a
// capacity release on its own: the source binds the original incarnation and
// feeds the durable release-once transaction, which holds the full charge until
// every evidence boundary is met.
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

// buildRetirementSource constructs the trusted source only on explicit opt-in.
// Without it, Delete keeps the fail-closed refusal and no production evidence
// class is ever presented to the ledger.
func buildRetirementSource(c configuration, s *admission.SQLiteStore) (*gateway.RetirementSource, error) {
	if err := validateRetirement(c); err != nil {
		return nil, err
	}
	if c.Retirement == nil {
		return nil, nil
	}
	return gateway.NewRetirementSource(s, c.Retirement.OneJobEphemeralPools)
}
