package brokerinput

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

// LedgerProfile is trusted server-side planning configuration, not provider
// input. It is not enrollment or execution authority. Every ledger pool,
// including unmanaged historical pools, requires explicit ownership and size.
type LedgerProfile struct {
	Repository string
	Size       admission.Resources
	// Optional exact stock execution binding. Without it no outstanding grant
	// is treated as reusable supply; its charge is always retained.
	Authority admission.StockProviderAuthority
	Execution admission.ExecutionImage
}

// Ledger obtains one coherent policy/configuration/charge revision from SQLite.
// It does not manufacture a pool profile from a total pool budget. Callers must
// supply reviewed profiles and later use the returned Sequence for grant CAS.
// No permissions or native readiness are implied by this advisory snapshot.
func Ledger(ctx context.Context, store *admission.SQLiteStore, profiles map[string]LedgerProfile, opt capacitybroker.Options) (capacitybroker.Snapshot, admission.BrokerGrantState, error) {
	if store == nil {
		return capacitybroker.Snapshot{}, admission.BrokerGrantState{}, capacitybroker.ErrSnapshot
	}
	state, charges, err := store.ReadBrokerPlanningState(ctx)
	if err != nil {
		return capacitybroker.Snapshot{}, admission.BrokerGrantState{}, err
	}
	snapshot, err := ledgerSnapshot(state, charges, profiles, opt)
	if err != nil {
		return capacitybroker.Snapshot{}, admission.BrokerGrantState{}, err
	}
	return snapshot, state, nil
}

func resources(r admission.Resources) capacitybroker.Resources {
	return capacitybroker.Resources{r.CPU, r.RAM, r.Disk, r.Runners}
}
func withinBudget(used, budget admission.Resources) bool {
	u, b := resources(used), resources(budget)
	for i := range u {
		if u[i] < 0 || b[i] < 0 || u[i] > b[i] {
			return false
		}
	}
	return true
}
func ledgerSnapshot(state admission.BrokerGrantState, charges []admission.BrokerPlanningCharge, profiles map[string]LedgerProfile, opt capacitybroker.Options) (capacitybroker.Snapshot, error) {
	fail := func() (capacitybroker.Snapshot, error) { return capacitybroker.Snapshot{}, capacitybroker.ErrSnapshot }
	if !state.Ready || state.Sequence < 0 || state.Config.MaxObservationAge <= 0 || len(profiles) != len(state.Config.Pools) || len(state.Config.Hosts) == 0 || admission.ValidateBrokerPolicy(state.Policy) != nil {
		return fail()
	}
	globalBudget, hostBudgets, err := overheadBudgets(state)
	if err != nil {
		return fail()
	}
	s := capacitybroker.Snapshot{Global: globalBudget, Hosts: map[string]capacitybroker.Host{}, Repositories: map[string]capacitybroker.Repository{}, Pools: map[string]capacitybroker.Pool{}, Complete: true}
	for id, h := range state.Config.Hosts {
		if h.ObservedAt.IsZero() || h.ObservedAt.After(opt.Now) || opt.Now.Sub(h.ObservedAt) > state.Config.MaxObservationAge {
			return fail()
		}
		if s.ObservedAt.IsZero() || h.ObservedAt.Before(s.ObservedAt) {
			s.ObservedAt = h.ObservedAt
		}
		target := capacitybroker.Host{Budget: hostBudgets[id], AcceptNew: h.Mode == "enabled" && h.Healthy}
		if p := h.FairUse; p != nil {
			target.HeavyCPU, target.HeavyMax = p.HeavyCPU, p.HeavyMax
		}
		s.Hosts[id] = target
	}
	for id, p := range state.Config.Pools {
		profile, ok := profiles[id]
		if !ok || profile.Repository == "" {
			return fail()
		}
		budget := resources(p.Budget)
		class := state.PoolProfiles[id].SizeProfile
		if birth, ok := state.PendingBirthPools[id]; ok {
			class = birth.SizeProfile
		}
		s.Pools[id] = capacitybroker.Pool{SizeProfile: class, Budget: &budget, Repository: profile.Repository, Size: resources(profile.Size), Hosts: append([]string(nil), p.Hosts...)}
		s.Repositories[profile.Repository] = capacitybroker.Repository{}
	}
	for _, r := range state.Policy.Repositories {
		s.Repositories[r.ID] = capacitybroker.Repository{Weight: r.Weight, Priority: r.Priority, MaxRunners: r.MaxRunners}
		for _, p := range r.Pools {
			pool, ok := s.Pools[p.ID]
			if !ok || pool.Repository != r.ID {
				return fail()
			}
			pool.MaxRunners, pool.WarmIdle = p.MaxRunners, p.WarmIdle
			s.Pools[p.ID] = pool
		}
	}
	groupCanRedeem := map[string]bool{}
	if len(state.Policy.Groups) > 0 {
		s.Groups = &capacitybroker.GroupHeadroom{ByPool: map[string]string{}, ByHost: map[string]string{}, SharedHosts: map[string][]string{}, Remaining: map[string]capacitybroker.Resources{}, Subdivisions: map[string]string{}, SubdivisionHosts: map[string][]string{}, ProfileRemaining: map[string]map[string]int64{}}
		used, ok := state.Policy.GroupCharges(state.Allocated)
		if !ok {
			return fail()
		}
		// The disjoint outer totals include retained physical usage on
		// dedicated hosts. Subdivisions overlap and must never be added again.
		ranked := false
		for _, g := range state.Policy.Groups {
			ranked = ranked || g.Weight != 0 || g.Priority != 0
		}
		if ranked {
			remaining := resources(state.Allocated.Global)
			s.Groups.Ranking = make(map[string]capacitybroker.GroupRanking)
			for _, g := range state.Policy.Groups {
				if g.ParentID != "" {
					continue
				}
				charged := resources(used[g.ID])
				for i, n := range charged {
					if n < 0 || remaining[i] < n {
						return fail()
					}
					remaining[i] -= n
				}
				s.Groups.Ranking[g.ID] = capacitybroker.GroupRanking{Priority: g.Priority, Weight: g.Weight, Charged: charged}
			}
			s.Groups.Ranking[""] = capacitybroker.GroupRanking{Charged: remaining}
		}
		for _, g := range state.Policy.Groups {
			held := used[g.ID]
			// Existing policies use zero for no additional group disk ceiling.
			disk := globalBudget[2]
			if g.Limit.Disk > 0 {
				disk = max(0, g.Limit.Disk-held.Disk)
			}
			s.Groups.Remaining[g.ID] = capacitybroker.Resources{max(0, g.Limit.CPU-held.CPU), max(0, g.Limit.RAM-held.RAM), disk, max(0, g.Limit.Runners-held.Runners)}
			groupCanRedeem[g.ID] = (g.Limit.Disk == 0 || held.Disk <= g.Limit.Disk) && held.CPU <= g.Limit.CPU && held.RAM <= g.Limit.RAM && held.Runners <= g.Limit.Runners
			byPool := s.Groups.ByPool
			if g.ParentID != "" {
				byPool = s.Groups.Subdivisions
				s.Groups.SubdivisionHosts[g.ID] = g.Hosts
			} else {
				for _, h := range g.Hosts {
					if ids, shared := s.Groups.SharedHosts[h]; shared {
						s.Groups.SharedHosts[h] = append(ids, g.ID)
					} else if previous := s.Groups.ByHost[h]; previous != "" {
						delete(s.Groups.ByHost, h)
						s.Groups.SharedHosts[h] = []string{previous, g.ID}
					} else {
						s.Groups.ByHost[h] = g.ID
					}
				}
			}
			for _, id := range g.Pools {
				byPool[id] = g.ID
			}
			for _, id := range g.Repositories {
				for _, repo := range state.Policy.Repositories {
					if id == repo.ID {
						for _, p := range repo.Pools {
							byPool[p.ID] = g.ID
						}
					}
				}
			}
		}
	}
	// Every member pool contributes its retained runners to the captured profile.
	// Profile changes with outstanding charges are fenced by admission.
	profileOverCap := map[string]map[string]bool{}
	for _, g := range state.Policy.Groups {
		if len(g.ProfileLimits) == 0 {
			continue
		}
		remaining := make(map[string]int64, len(g.ProfileLimits))
		for profile, limit := range g.ProfileLimits {
			remaining[profile] = limit
		}
		byPool := s.Groups.ByPool
		if g.ParentID != "" {
			byPool = s.Groups.Subdivisions
		}
		for pool, group := range byPool {
			if group != g.ID {
				continue
			}
			name := s.Pools[pool].SizeProfile
			if name == "" {
				return fail()
			}
			if _, limited := remaining[name]; limited {
				remaining[name] -= state.Allocated.Pools[pool].Runners
			}
		}
		profileOverCap[g.ID] = map[string]bool{}
		for name, count := range remaining {
			if count < 0 {
				profileOverCap[g.ID][name] = true
				remaining[name] = 0
			}
		}
		s.Groups.ProfileRemaining[g.ID] = remaining
	}
	for _, c := range charges {
		s.Charges = append(s.Charges, capacitybroker.Charge{ID: c.ID, Host: c.Host, Pool: c.Pool, Resources: resources(c.Resources)})
	}
	// Grant schema does not bind a queued job. Reuse each unused pool grant
	// once as provisional planned supply and suppress extra warm issuance.
	// IDs and states remain durable in the ledger; no job-to-runner claim.
	for _, g := range state.Grants {
		if g.RedeemableAt(opt.Now) && (state.Policy.Revision == 0 || g.EvidenceBound) {
			profile, exists := profiles[g.Spec.Authority.PoolID]
			binding, bound := state.PoolBinding(g.Spec.Authority.PoolID, g.Spec.Host)
			host, hostKnown := s.Hosts[g.Spec.Host]
			eligible := false
			for _, id := range state.Config.Pools[g.Spec.Authority.PoolID].Hosts {
				if id == g.Spec.Host {
					eligible = true
				}
			}
			if groups := s.Groups; groups != nil {
				pool := g.Spec.Authority.PoolID
				permitted := groups.AllowsPool(pool, g.Spec.Host)
				for _, group := range groups.PoolGroups(pool) {
					if group != "" && (!groupCanRedeem[group] || profileOverCap[group][s.Pools[pool].SizeProfile]) {
						permitted = false
					}
				}
				if !permitted {
					continue
				}
			}
			if host.HeavyMax > 0 && g.Spec.Resources.CPU >= host.HeavyCPU && state.Allocated.Heavy[g.Spec.Host] > host.HeavyMax || !withinBudget(state.Allocated.Global, state.Config.Global) ||
				!withinBudget(state.Allocated.Hosts[g.Spec.Host], state.Config.Hosts[g.Spec.Host].Budget) ||
				!withinBudget(state.Allocated.Pools[g.Spec.Authority.PoolID], state.Config.Pools[g.Spec.Authority.PoolID].Budget) ||
				!exists || !bound || binding.Sequence != g.Spec.HostBindingSequence || !hostKnown || !host.AcceptNew || !eligible || g.Spec.Resources != profile.Size ||
				profile.Authority != g.Spec.Authority || !reflect.DeepEqual(profile.Execution, g.Spec.Execution) {
				// Expired or obsolete-profile grants stay charged, but cannot
				// represent demand service. Only durable retirement frees them.
				continue
			}
			p, ok := s.Pools[g.Spec.Authority.PoolID]
			if !ok {
				return fail()
			}
			p.PendingWarm += g.Spec.Resources.Runners
			p.OutstandingGrants += g.Spec.Resources.Runners
			s.Pools[g.Spec.Authority.PoolID] = p
		}
	}
	// Retain charges above even for pools no longer covered by an
	// active DIR quota. Only future assignments lose this destination.
	for id, pool := range s.Pools {
		eligible := pool.Hosts[:0]
		for _, host := range pool.Hosts {
			status := state.FairUse[host]
			if p := state.Config.Hosts[host].FairUse; p != nil && p.Mode == "enforce" && status.Runtime != nil && len(status.Runtime.DIR) > 0 && !p.AllowsPool(status, id) {
				continue
			}
			eligible = append(eligible, host)
		}
		pool.Hosts = eligible
		s.Pools[id] = pool
	}
	// A pressure hold affects only the next award. Existing grants above
	// stay in the snapshot and continue to consume physical capacity.
	for id, h := range state.Config.Hosts {
		if h.FairUse != nil {
			status, ok := state.FairUse[id]
			if (!ok && h.FairUse.Mode != "observe" && h.FairUse.Mode != "warn") || status.Held {
				host := s.Hosts[id]
				host.AcceptNew = false
				s.Hosts[id] = host
			} else if h.FairUse.Shared || status.Warning && (h.FairUse.Mode == "redirect" || h.FairUse.Mode == "enforce" || h.FairUse.Mode == "" && state.Policy.Placement == admission.PlacementPreserveSoleFits) {
				if s.Restricted == nil {
					s.Restricted = map[string]bool{}
				}
				s.Restricted[id] = true
			}
		}
	}
	raw, err := json.Marshal(struct {
		Sequence int64
		Policy   admission.BrokerPolicy
		Profiles map[string]LedgerProfile
		Snapshot capacitybroker.Snapshot
	}{state.Sequence, state.Policy, profiles, s})
	if err != nil {
		return fail()
	}
	hash := sha256.Sum256(raw)
	s.Revision = hex.EncodeToString(hash[:])
	// Run the same bounded structural/freshness validation as the planner.
	// Discard the advisory assignments; this function never issues grants.
	if _, err := capacitybroker.Build(s, opt); err != nil {
		return fail()
	}
	return s, nil
}
