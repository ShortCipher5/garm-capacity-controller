//go:build linux

package brokerinput

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

// A transfer keeps every existing charge. When a ceiling falls below the
// retained usage, no original in that budget can transfer until the excess
// is gone. Only select an unused original in the affected budget, and wait
// for an in-progress withdrawal there before requesting another one.
func preparationBudget(state admission.BrokerGrantState, snap capacitybroker.Snapshot) (map[string]bool, admission.DirPreparation, error) {
	var victim admission.DirPreparation
	if len(state.DirPreparations) == 0 {
		return nil, victim, nil
	}
	usage := state.Allocated
	groups, ok := state.Policy.GroupCharges(usage)
	if !ok {
		return nil, victim, capacitybroker.ErrSnapshot
	}
	type profileKey struct{ group, profile string }
	profiles := map[profileKey]int64{}
	repositories := map[string]int64{}
	for id, p := range snap.Pools {
		n := usage.Pools[id].Runners
		repositories[p.Repository] += n
		if snap.Groups != nil {
			for _, g := range snap.Groups.PoolGroups(id) {
				if g != "" {
					profiles[profileKey{g, p.SizeProfile}] += n
				}
			}
		}
	}
	exceeds := func(used, limit admission.Resources) bool {
		return used.CPU > limit.CPU || used.RAM > limit.RAM || used.Runners > limit.Runners || limit.Disk > 0 && used.Disk > limit.Disk
	}
	blocked := map[string]bool{}
	// Prefer cancelling unfinished work. Pool IDs break ties independently
	// of policy, observation and database ordering.
	mark := func(applies func(admission.DirPreparation) bool) {
		var candidate admission.DirPreparation
		pending := false
		for _, p := range state.DirPreparations {
			if !applies(p) {
				continue
			}
			blocked[p.Pool] = true
			if p.State == "withdrawing" {
				pending = true
				continue
			}
			if preferWithdrawal(p, candidate) {
				candidate = p
			}
		}
		if !pending && candidate.ID != "" && preferWithdrawal(candidate, victim) {
			victim = candidate
		}
	}
	if exceeds(usage.Global, state.Config.Global) {
		mark(func(admission.DirPreparation) bool { return true })
	}
	for _, p := range state.DirPreparations {
		if h := state.Config.Hosts[p.Host].FairUse; h.Active() && h.HeavyCPU > 0 && usage.Heavy[p.Host] > h.HeavyMax {
			mark(func(row admission.DirPreparation) bool { return row.Host == p.Host && row.Size.CPU >= h.HeavyCPU })
		}
		if exceeds(usage.Hosts[p.Host], state.Config.Hosts[p.Host].Budget) {
			mark(func(row admission.DirPreparation) bool { return row.Host == p.Host })
		}
		if exceeds(usage.Pools[p.Pool], state.Config.Pools[p.Pool].Budget) {
			mark(func(row admission.DirPreparation) bool { return row.Pool == p.Pool })
		}
	}
	for _, r := range state.Policy.Repositories {
		if repositories[r.ID] > r.MaxRunners {
			mark(func(p admission.DirPreparation) bool { return p.Repository == r.ID })
		}
	}
	for _, g := range state.Policy.Groups {
		member := func(p admission.DirPreparation) bool {
			ids := snap.Groups.PoolGroups(p.Pool)
			return ids[0] == g.ID || ids[1] == g.ID
		}
		if exceeds(groups[g.ID], g.Limit) {
			mark(member)
		}
		for name, limit := range g.ProfileLimits {
			if profiles[profileKey{g.ID, name}] > limit {
				mark(func(p admission.DirPreparation) bool { return p.Profile == name && member(p) })
			}
		}
	}
	return blocked, victim, nil
}

func preferWithdrawal(p, current admission.DirPreparation) bool {
	if current.ID == "" {
		return true
	}
	if p.State != current.State {
		return p.State == "preparing"
	}
	return p.Pool < current.Pool
}
