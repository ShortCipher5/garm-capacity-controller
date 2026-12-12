package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// ScalingLimitBudget compares a desired controller budget against live charged
// usage and explicitly flags when a lowered cap stops new placements while
// keeping active runners charged until reconciled.
type ScalingLimitBudget struct {
	ID                           string              `json:"id"`
	Scope                        string              `json:"scope"` // "controller_policy"
	Mode                         string              `json:"mode,omitempty"`
	Budget                       admission.Resources `json:"budget"`
	Allocated                    admission.Resources `json:"allocated"`
	OverLimitNewPlacementsPaused bool                `json:"over_limit_new_placements_stopped"`
	PlacementHold                string              `json:"placement_hold,omitempty"`
	ObservationStatus            string              `json:"observation_status,omitempty"`
	ObservedAt                   *time.Time          `json:"observed_at,omitempty"`
}

// ScalingPoolSummary presents desired controller policy, live charged usage,
// immutable pool size profile mapping, and effective upstream Stock GARM
// settings side-by-side without conflating them.
type ScalingPoolSummary struct {
	ControllerMinPrepared        int64                `json:"controller_min_prepared"`
	PreparationState             string               `json:"preparation_state,omitempty"`
	PreparationSize              *admission.Resources `json:"preparation_size,omitempty"`
	CommissionedSize             bool                 `json:"commissioned_size,omitempty"`
	PoolID                       string               `json:"pool_id"`
	RepositoryID                 string               `json:"repository_id"`
	ControllerMaxRunners         int64                `json:"controller_max_runners"`
	ControllerWarmIdle           int64                `json:"controller_warm_idle"`
	LiveAllocatedRunners         int64                `json:"live_allocated_runners"`
	OverLimitNewPlacementsPaused bool                 `json:"over_limit_new_placements_stopped"`
	SizeProfile                  string               `json:"size_profile,omitempty"`
	SizeProfileSequence          int64                `json:"size_profile_sequence,omitempty"`
	SizeProfileResources         *admission.Resources `json:"size_profile_resources,omitempty"`
	UpstreamGarm                 *ScalingPoolUpstream `json:"upstream_garm,omitempty"`
	UpstreamState                string               `json:"upstream_state"`
	UpstreamDiffersFromPolicy    bool                 `json:"upstream_differs_from_controller"`
	LedgerBudget                 *admission.Resources `json:"ledger_budget,omitempty"`
	LedgerCharged                admission.Resources  `json:"ledger_charged"`
	PlacementHold                string               `json:"placement_hold,omitempty"`
}

type ScalingPoolUpstream struct {
	Source         string `json:"source"` // "upstream_garm"
	Enabled        bool   `json:"enabled"`
	MaxRunners     uint64 `json:"max_runners"`
	MinIdleRunners uint64 `json:"min_idle_runners"`
	Priority       uint64 `json:"priority"`
}

type ScalingRepositorySummary struct {
	RepositoryID                 string               `json:"repository_id"`
	Owner                        string               `json:"owner,omitempty"`
	Name                         string               `json:"name,omitempty"`
	ControllerWeight             uint32               `json:"controller_weight"`
	ControllerMaxRunners         int64                `json:"controller_max_runners"`
	LiveAllocatedRunners         int64                `json:"live_allocated_runners"`
	ChargeAttribution            string               `json:"charge_attribution"`
	OverLimitNewPlacementsPaused bool                 `json:"over_limit_new_placements_stopped"`
	UpstreamPoolBalancingType    string               `json:"upstream_pool_balancing_type,omitempty"`
	Pools                        []ScalingPoolSummary `json:"pools"`
	PlacementHold                string               `json:"placement_hold,omitempty"`
}

type ScalingGroupSummary struct {
	ParentID                     string                        `json:"parent_id,omitempty"`
	ID                           string                        `json:"id"`
	Name                         string                        `json:"name"`
	Hosts                        []string                      `json:"hosts"`
	Pools                        []string                      `json:"pools"`
	ControllerMaxRunners         int64                         `json:"controller_max_runners"`
	LiveAllocatedRunners         int64                         `json:"live_allocated_runners"`
	OverLimitNewPlacementsPaused bool                          `json:"over_limit_new_placements_stopped"`
	Limit                        admission.Resources           `json:"limit"`
	Charged                      admission.Resources           `json:"charged"`
	PlacementHold                string                        `json:"placement_hold,omitempty"`
	ChargeDetails                *admission.GroupChargeDetails `json:"charge_details,omitempty"`
}

// ScalingSummaryView is a read-only unified overview distinguishing Desired
// Controller Policy vs Effective Upstream GARM Settings vs Live Charged Usage.
type ScalingSummaryView struct {
	ObservedAt             time.Time                  `json:"observed_at"`
	PolicyRevision         string                     `json:"policy_revision"`
	BrokerPolicyRevision   int64                      `json:"broker_policy_revision"`
	UpstreamGarmAvailable  bool                       `json:"upstream_garm_available"`
	UpstreamObservedAt     *time.Time                 `json:"upstream_observed_at,omitempty"`
	UnattributedRunners    int64                      `json:"unattributed_charged_runners"`
	LedgerSequence         int64                      `json:"ledger_sequence"`
	Global                 ScalingLimitBudget         `json:"global"`
	Hosts                  []ScalingLimitBudget       `json:"hosts"`
	Repositories           []ScalingRepositorySummary `json:"repositories"`
	Groups                 []ScalingGroupSummary      `json:"groups"`
	Profiles               []admission.Profile        `json:"profiles"`
	LoweringCapNotice      string                     `json:"lowering_cap_notice"`
	ProfileChangeNotice    string                     `json:"profile_change_notice"`
	PolicyVsUpstreamNotice string                     `json:"policy_vs_upstream_notice"`
}

func budgetOverLimit(budget, allocated admission.Resources) bool {
	if allocated.CPU > budget.CPU || allocated.RAM > budget.RAM || allocated.Runners > budget.Runners {
		return true
	}
	if budget.Disk > 0 && allocated.Disk > budget.Disk {
		return true
	}
	return false
}

func (h *Handler) serveScalingSummary(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, message string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		fail(http.StatusMethodNotAllowed, "GET required")
		return
	}
	if !h.profileReadAuthenticated(r) {
		h.audit("scaling summary authentication rejected")
		fail(http.StatusUnauthorized, "token rejected")
		return
	}
	now := time.Now().UTC()
	snap, profiles, err := h.store.ReadScalingAccounting(r.Context())
	if err != nil {
		fail(http.StatusServiceUnavailable, "scaling summary unavailable")
		return
	}
	bp := snap.Policy
	if profiles == nil {
		profiles = []admission.Profile{}
	}
	mappings := snap.PoolProfiles
	preparations := map[string]admission.DirPreparation{}
	for _, p := range snap.DirPreparations {
		preparations[p.Pool] = p
	}
	repoCharges, incompleteCharges, unassigned := scalingRepositoryCharges(snap)

	upstreamRepos := map[string]garmapi.ManagedRepository{}
	upstreamPools := map[string]garmapi.ManagedPool{}
	var upstreamAt *time.Time
	if h.garm != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		readStarted := time.Now().UTC()
		gSnap, gErr := h.garm.Snapshot(ctx)
		cancel()
		if gErr == nil && gSnap.SettingsAvailable {
			upstreamAt = &readStarted
			for _, repo := range gSnap.Settings.Repositories {
				upstreamRepos[repo.ID] = repo
			}
			for _, pool := range gSnap.Settings.Pools {
				upstreamPools[pool.ID] = pool
			}
		}
	}

	view := ScalingSummaryView{
		ObservedAt:            now,
		LedgerSequence:        snap.Sequence,
		UpstreamObservedAt:    upstreamAt,
		UnattributedRunners:   unassigned,
		PolicyRevision:        admission.PolicyRevision(snap.Config),
		BrokerPolicyRevision:  bp.Revision,
		UpstreamGarmAvailable: upstreamAt != nil,
		Global: ScalingLimitBudget{
			ID:                           "global",
			Scope:                        "controller_policy",
			Budget:                       snap.Config.Global,
			Allocated:                    snap.Allocated.Global,
			OverLimitNewPlacementsPaused: budgetOverLimit(snap.Config.Global, snap.Allocated.Global),
			PlacementHold:                scalingBudgetHold(snap.Config.Global, snap.Allocated.Global, true),
		},
		Hosts:        []ScalingLimitBudget{},
		Repositories: []ScalingRepositorySummary{},
		Groups:       []ScalingGroupSummary{},
		Profiles:     profiles,
		LoweringCapNotice: "Lowering a budget or runner cap below live usage blocks new placements immediately " +
			"(over_limit_new_placements_stopped=true) without deleting active runners or freeing charged capacity prematurely.",
		ProfileChangeNotice: "Runner-size profile edits and retirements apply only to eligible new runners or new immutable pool-mapping revisions; " +
			"existing running runners and already-captured immutable pool mappings keep their original resources.",
		PolicyVsUpstreamNotice: "Desired controller policy (ledger budgets, repository weights, pool caps, warm-idle targets) is displayed separately " +
			"from effective upstream Stock GARM settings (max_runners, min_idle_runners, enabled, priority, pool_balancing_type).",
	}

	if view.Global.PlacementHold == "" && !snap.Ready {
		view.Global.PlacementHold = "ledger_reconciliation_required"
	}
	hostIDs := make([]string, 0, len(snap.Config.Hosts))
	for id := range snap.Config.Hosts {
		hostIDs = append(hostIDs, id)
	}
	sort.Strings(hostIDs)
	for _, id := range hostIDs {
		host := snap.Config.Hosts[id]
		alloc := snap.Allocated.Hosts[id]
		status, hold := "unavailable", ""
		var observed *time.Time
		if at := host.ObservedAt; !at.IsZero() {
			observed = &at
			status = "stale"
			if age := now.Sub(at); age >= 0 && age <= snap.Config.MaxObservationAge {
				status = "fresh"
			}
		}
		switch {
		case host.Mode == "disabled":
			hold = "host_paused"
		case host.Mode == "draining":
			hold = "host_draining"
		case status != "fresh":
			hold = "host_observation_unavailable"
		case !host.Healthy:
			hold = "host_observed_unhealthy"
		default:
			hold = scalingBudgetHold(host.Budget, alloc, true)
			if hold == "" && !snap.Ready {
				hold = "ledger_reconciliation_required"
			}
		}
		view.Hosts = append(view.Hosts, ScalingLimitBudget{
			ID:                           id,
			Scope:                        "controller_policy",
			Mode:                         host.Mode,
			ObservedAt:                   observed,
			ObservationStatus:            status,
			PlacementHold:                hold,
			Budget:                       host.Budget,
			Allocated:                    alloc,
			OverLimitNewPlacementsPaused: budgetOverLimit(host.Budget, alloc),
		})
	}

	for _, repo := range bp.Repositories {
		repoSum := ScalingRepositorySummary{
			RepositoryID:         repo.ID,
			ControllerWeight:     repo.Weight,
			ControllerMaxRunners: repo.MaxRunners,
			LiveAllocatedRunners: repoCharges[repo.ID],
			ChargeAttribution:    "verified",
			Pools:                []ScalingPoolSummary{},
		}
		if incompleteCharges[repo.ID] || unassigned > 0 {
			repoSum.ChargeAttribution = "incomplete"
		}
		if upRepo, ok := upstreamRepos[repo.ID]; ok {
			repoSum.Owner = upRepo.Owner
			repoSum.Name = upRepo.Name
			repoSum.UpstreamPoolBalancingType = upRepo.Balancer
		}
		for _, pool := range repo.Pools {
			charged := snap.Allocated.Pools[pool.ID]
			allocRunners := charged.Runners
			pSum := ScalingPoolSummary{
				PoolID:                       pool.ID,
				RepositoryID:                 repo.ID,
				ControllerMaxRunners:         pool.MaxRunners,
				ControllerWarmIdle:           pool.WarmIdle,
				ControllerMinPrepared:        pool.MinPrepared,
				LiveAllocatedRunners:         allocRunners,
				LedgerCharged:                charged,
				UpstreamState:                "unavailable",
				PlacementHold:                scalingRunnerCapHold(pool.MaxRunners, allocRunners),
				OverLimitNewPlacementsPaused: allocRunners > pool.MaxRunners,
			}
			if p, ok := preparations[pool.ID]; ok {
				pSum.PreparationState = p.State
				pSum.PreparationSize = &p.Size
			}
			if configured, ok := snap.Config.Pools[pool.ID]; ok {
				budget := configured.Budget
				pSum.LedgerBudget = &budget
				if pSum.PlacementHold == "" {
					pSum.PlacementHold = scalingBudgetHold(budget, charged, true)
				}
			} else if pSum.PlacementHold == "" {
				pSum.PlacementHold = "ledger_pool_unassigned"
			}
			if mapping, ok := mappings[pool.ID]; ok && mapping.Repository == repo.ID && !snap.PoolOwnerConflicts[pool.ID] {
				res := mapping.Resources
				pSum.SizeProfile = mapping.SizeProfile
				pSum.SizeProfileSequence = mapping.Sequence
				pSum.SizeProfileResources = &res
			} else if pending, ok := snap.PendingBirthPools[pool.ID]; ok && pending.Repository == repo.ID && !snap.PoolOwnerConflicts[pool.ID] {
				pSum.SizeProfile, pSum.SizeProfileResources, pSum.CommissionedSize = pending.SizeProfile, &pending.Resources, true
			} else if pSum.PlacementHold == "" {
				pSum.PlacementHold = "pool_profile_unverified"
			}
			if upPool, ok := upstreamPools[pool.ID]; ok && upPool.RepositoryID == repo.ID {
				pSum.UpstreamState = "observed"
				pSum.UpstreamGarm = &ScalingPoolUpstream{
					Source:         "upstream_garm",
					Enabled:        upPool.Enabled,
					MaxRunners:     upPool.MaxRunners,
					MinIdleRunners: upPool.MinIdleRunners,
					Priority:       upPool.Priority,
				}
				if pSum.PlacementHold == "" && !upPool.Enabled {
					pSum.PlacementHold = "upstream_pool_disabled"
				}
				if upPool.MaxRunners != uint64(pool.MaxRunners) || upPool.MinIdleRunners != uint64(pool.WarmIdle) {
					pSum.UpstreamDiffersFromPolicy = true
				}
			} else if ok {
				pSum.UpstreamState = "ownership_conflict"
				if pSum.PlacementHold == "" || pSum.PlacementHold == "pool_profile_unverified" {
					pSum.PlacementHold = "upstream_pool_ownership_conflict"
				}
			} else if upstreamAt != nil {
				pSum.UpstreamState = "not_observed"
			}
			if pSum.PlacementHold == "" && !snap.Ready {
				pSum.PlacementHold = "ledger_reconciliation_required"
			}
			repoSum.Pools = append(repoSum.Pools, pSum)
		}
		repoSum.OverLimitNewPlacementsPaused = repoSum.LiveAllocatedRunners > repo.MaxRunners
		repoSum.PlacementHold = scalingRunnerCapHold(repo.MaxRunners, repoSum.LiveAllocatedRunners)
		if repoSum.PlacementHold == "" && repoSum.ChargeAttribution == "incomplete" {
			repoSum.PlacementHold = "repository_charge_attribution_incomplete"
		}
		if repoSum.PlacementHold == "" && !snap.Ready {
			repoSum.PlacementHold = "ledger_reconciliation_required"
		}
		view.Repositories = append(view.Repositories, repoSum)
	}

	groupCharges := snap.GroupChargeDetails()
	chargedGroups, ok := bp.GroupCharges(snap.Allocated)
	if !ok {
		fail(http.StatusServiceUnavailable, "server group accounting unavailable")
		return
	}
	for _, g := range bp.Groups {
		charged := chargedGroups[g.ID]
		pools := append([]string{}, g.Pools...)
		for _, repo := range bp.Repositories {
			for _, id := range g.Repositories {
				if repo.ID == id {
					for _, pool := range repo.Pools {
						pools = append(pools, pool.ID)
					}
				}
			}
		}
		sort.Strings(pools)
		summary := ScalingGroupSummary{
			ID: g.ID, ParentID: g.ParentID, Name: g.Name, Hosts: append([]string{}, g.Hosts...), Pools: pools,
			ControllerMaxRunners: g.Limit.Runners, LiveAllocatedRunners: charged.Runners,
			OverLimitNewPlacementsPaused: budgetOverLimit(g.Limit, charged),
			Limit:                        g.Limit, Charged: charged, PlacementHold: scalingBudgetHold(g.Limit, charged, false),
		}
		if details, ok := groupCharges[g.ID]; ok {
			summary.ChargeDetails = &details
		}
		view.Groups = append(view.Groups, summary)
	}

	_ = json.NewEncoder(w).Encode(view)
}

// Attribute current charges from immutable ownership, including unlisted
// sibling pools. A configured association alone remains a partial subtotal.
func scalingRepositoryCharges(snap admission.BrokerGrantState) (map[string]int64, map[string]bool, int64) {
	configured := map[string]string{}
	for _, repo := range snap.Policy.Repositories {
		for _, pool := range repo.Pools {
			configured[pool.ID] = repo.ID
		}
	}
	type source struct{ identity, controller string }
	owners := map[string]source{}
	incomplete := map[string]bool{}
	conflictingRepositories := map[string]bool{}
	record := func(repo string, origin source) {
		if previous, exists := owners[repo]; exists && previous != origin {
			conflictingRepositories[repo] = true
		}
		owners[repo] = origin
	}
	for _, profile := range snap.PoolProfiles {
		record(profile.Repository, source{profile.SourceIdentity, profile.Authority.Controller})
	}
	for _, pending := range snap.PendingBirthPools {
		record(pending.Repository, source{pending.SourceIdentity, pending.Controller})
	}
	byRepo := map[string]int64{}
	var unassigned int64
	for poolID, charged := range snap.Allocated.Pools {
		if charged.Runners == 0 {
			continue
		}
		profile, mapped := snap.PoolProfiles[poolID]
		repoID := configured[poolID]
		owner := profile.Repository
		pending, prospective := snap.PendingBirthPools[poolID]
		if prospective {
			owner = pending.Repository
		}
		switch {
		case (prospective && mapped) || snap.PoolOwnerConflicts[poolID] || conflictingRepositories[owner] || ((mapped || prospective) && repoID != "" && owner != repoID):
			unassigned += charged.Runners
		case mapped || prospective:
			byRepo[owner] += charged.Runners
		case repoID != "":
			incomplete[repoID] = true
			byRepo[repoID] += charged.Runners
		default:
			unassigned += charged.Runners
		}
	}
	return byRepo, incomplete, unassigned
}

func scalingRunnerCapHold(cap, used int64) string {
	switch {
	case cap == 0:
		return "controller_runner_cap_zero"
	case used > cap:
		return "controller_runner_cap_exceeded"
	case used == cap:
		return "controller_runner_cap_reached"
	default:
		return ""
	}
}

func scalingBudgetHold(budget, used admission.Resources, disk bool) string {
	if budgetOverLimit(budget, used) {
		return "ledger_budget_exceeded"
	}
	if used.CPU >= budget.CPU || used.RAM >= budget.RAM || used.Runners >= budget.Runners ||
		(disk && budget.Disk > 0 && used.Disk >= budget.Disk) {
		return "ledger_budget_reached"
	}
	return ""
}
