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
}

// ScalingPoolSummary presents desired controller policy, live charged usage,
// immutable pool size profile mapping, and effective upstream Stock GARM
// settings side-by-side without conflating them.
type ScalingPoolSummary struct {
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
	UpstreamDiffersFromPolicy    bool                 `json:"upstream_differs_from_controller"`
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
	OverLimitNewPlacementsPaused bool                 `json:"over_limit_new_placements_stopped"`
	UpstreamPoolBalancingType    string               `json:"upstream_pool_balancing_type,omitempty"`
	Pools                        []ScalingPoolSummary `json:"pools"`
}

type ScalingGroupSummary struct {
	ID                           string   `json:"id"`
	Hosts                        []string `json:"hosts"`
	Pools                        []string `json:"pools"`
	ControllerMaxRunners         int64    `json:"controller_max_runners"`
	LiveAllocatedRunners         int64    `json:"live_allocated_runners"`
	OverLimitNewPlacementsPaused bool     `json:"over_limit_new_placements_stopped"`
}

// ScalingSummaryView is a read-only unified overview distinguishing Desired
// Controller Policy vs Effective Upstream GARM Settings vs Live Charged Usage.
type ScalingSummaryView struct {
	ObservedAt             time.Time                  `json:"observed_at"`
	PolicyRevision         string                     `json:"policy_revision"`
	BrokerPolicyRevision   int64                      `json:"broker_policy_revision"`
	UpstreamGarmAvailable  bool                       `json:"upstream_garm_available"`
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
	snap, err := h.store.ReadSnapshot(r.Context())
	if err != nil {
		fail(http.StatusServiceUnavailable, "scaling summary unavailable")
		return
	}
	bp, err := h.store.BrokerPolicy(r.Context())
	if err != nil {
		fail(http.StatusServiceUnavailable, "broker policy unavailable")
		return
	}
	profiles, err := h.store.Profiles(r.Context())
	if err != nil {
		fail(http.StatusServiceUnavailable, "profiles unavailable")
		return
	}
	if profiles == nil {
		profiles = []admission.Profile{}
	}
	mappings, _ := h.store.CurrentBrokerPoolProfiles(r.Context())

	upstreamRepos := map[string]garmapi.ManagedRepository{}
	upstreamPools := map[string]garmapi.ManagedPool{}
	upstreamAvailable := false
	if h.garm != nil {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		gSnap, gErr := h.garm.Snapshot(ctx)
		cancel()
		if gErr == nil && gSnap.SettingsAvailable {
			upstreamAvailable = true
			for _, repo := range gSnap.Settings.Repositories {
				upstreamRepos[repo.ID] = repo
			}
			for _, pool := range gSnap.Settings.Pools {
				upstreamPools[pool.ID] = pool
			}
		}
	}

	view := ScalingSummaryView{
		ObservedAt:            time.Now().UTC(),
		PolicyRevision:        admission.PolicyRevision(snap.Config),
		BrokerPolicyRevision:  bp.Revision,
		UpstreamGarmAvailable: upstreamAvailable,
		Global: ScalingLimitBudget{
			ID:                           "global",
			Scope:                        "controller_policy",
			Budget:                       snap.Config.Global,
			Allocated:                    snap.Allocated.Global,
			OverLimitNewPlacementsPaused: budgetOverLimit(snap.Config.Global, snap.Allocated.Global),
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

	hostIDs := make([]string, 0, len(snap.Config.Hosts))
	for id := range snap.Config.Hosts {
		hostIDs = append(hostIDs, id)
	}
	sort.Strings(hostIDs)
	for _, id := range hostIDs {
		host := snap.Config.Hosts[id]
		alloc := snap.Allocated.Hosts[id]
		view.Hosts = append(view.Hosts, ScalingLimitBudget{
			ID:                           id,
			Scope:                        "controller_policy",
			Mode:                         host.Mode,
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
			Pools:                []ScalingPoolSummary{},
		}
		if upRepo, ok := upstreamRepos[repo.ID]; ok {
			repoSum.Owner = upRepo.Owner
			repoSum.Name = upRepo.Name
			repoSum.UpstreamPoolBalancingType = upRepo.Balancer
		}
		for _, pool := range repo.Pools {
			allocRunners := snap.Allocated.Pools[pool.ID].Runners
			repoSum.LiveAllocatedRunners += allocRunners
			pSum := ScalingPoolSummary{
				PoolID:                       pool.ID,
				RepositoryID:                 repo.ID,
				ControllerMaxRunners:         pool.MaxRunners,
				ControllerWarmIdle:           pool.WarmIdle,
				LiveAllocatedRunners:         allocRunners,
				OverLimitNewPlacementsPaused: allocRunners > pool.MaxRunners,
			}
			if mapping, ok := mappings[pool.ID]; ok {
				res := mapping.Resources
				pSum.SizeProfile = mapping.SizeProfile
				pSum.SizeProfileSequence = mapping.Sequence
				pSum.SizeProfileResources = &res
			}
			if upPool, ok := upstreamPools[pool.ID]; ok {
				pSum.UpstreamGarm = &ScalingPoolUpstream{
					Source:         "upstream_garm",
					Enabled:        upPool.Enabled,
					MaxRunners:     upPool.MaxRunners,
					MinIdleRunners: upPool.MinIdleRunners,
					Priority:       upPool.Priority,
				}
				if int64(upPool.MaxRunners) != pool.MaxRunners || int64(upPool.MinIdleRunners) != pool.WarmIdle {
					pSum.UpstreamDiffersFromPolicy = true
				}
			}
			repoSum.Pools = append(repoSum.Pools, pSum)
		}
		repoSum.OverLimitNewPlacementsPaused = repoSum.LiveAllocatedRunners > repo.MaxRunners
		view.Repositories = append(view.Repositories, repoSum)
	}

	for _, g := range bp.Groups {
		var live int64
		for _, pid := range g.Pools {
			live += snap.Allocated.Pools[pid].Runners
		}
		view.Groups = append(view.Groups, ScalingGroupSummary{
			ID:                           g.ID,
			Hosts:                        append([]string(nil), g.Hosts...),
			Pools:                        append([]string(nil), g.Pools...),
			ControllerMaxRunners:         g.Limit.Runners,
			LiveAllocatedRunners:         live,
			OverLimitNewPlacementsPaused: g.Limit.Runners > 0 && live > g.Limit.Runners,
		})
	}

	_ = json.NewEncoder(w).Encode(view)
}
