package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"
	"time"
)

func (h *Handler) serveBrokerPolicy(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	switch r.Method {
	case http.MethodGet:
		if !h.profileReadAuthenticated(r) {
			fail(401, "token rejected")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		state, err := h.store.ReadBrokerGrantState(ctx)
		if err != nil {
			fail(503, "advisory policy unavailable")
			return
		}
		hosts := make([]string, 0, len(state.Config.Hosts))
		for id := range state.Config.Hosts {
			hosts = append(hosts, id)
		}
		sort.Strings(hosts)
		charged, ok := state.Policy.GroupCharges(state.Allocated)
		if !ok {
			fail(503, "group accounting unavailable")
			return
		}
		profileSet := map[string]bool{}
		poolSizes := map[string]string{}
		for pool, p := range state.PoolProfiles {
			profileSet[p.SizeProfile] = true
			poolSizes[pool] = p.SizeProfile
		}
		for pool, p := range state.PendingBirthPools {
			profileSet[p.SizeProfile] = true
			poolSizes[pool] = p.SizeProfile
		}
		profiles := make([]string, 0, len(profileSet))
		for name := range profileSet {
			profiles = append(profiles, name)
		}
		sort.Strings(profiles)
		var workflowBound, preparationEligible []string
		concurrent := false
		if h.fleetPolicyGeneration > 0 {
			act, authority, err := h.store.LookupTier1Activation(r.Context())
			if err != nil || authority.Generation != h.fleetPolicyGeneration || authority.Status != "active" {
				fail(503, "active writer scope unavailable")
				return
			}
			concurrent = act.Spec.ConcurrentDirPools
			// A pool can be commissioned before its first native owner exists.
			// Use the same predicate as the writer when displaying idle policy.
			for _, repo := range state.Policy.Repositories {
				for _, pool := range repo.Pools {
					if act.Spec.CanPrepareDirPool(pool.ID) {
						preparationEligible = append(preparationEligible, pool.ID)
					}
					if act.Spec.GuardsDirPool(pool.ID) {
						workflowBound = append(workflowBound, pool.ID)
					}
				}
			}
		}
		raw, err := json.Marshal(map[string]any{"group_scheduling": true, "preparation_eligible_pools": preparationEligible, "concurrent_dir_pools": concurrent, "pool_sizes": poolSizes, "workflow_bound_pools": workflowBound, "eligible_profiles": profiles, "eligible_hosts": hosts, "group_charges": charged, "policy": state.Policy, "status": projectBrokerStatus(state, time.Now()), "advisory_only": true, "writes_enabled": h.management || h.fleetPolicyGeneration > 0})
		if err != nil || len(raw) > 2<<20 {
			fail(503, "policy comparison unavailable")
			return
		}
		_, _ = w.Write(raw)
	case http.MethodPut:
		if !h.profileWriteAuthenticated(w, r) {
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			fail(415, "JSON required")
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 262145))
		if err != nil || len(body) > 262144 {
			fail(413, "request too large")
			return
		}
		if !uniqueJSON(body) {
			fail(400, "invalid advisory policy")
			return
		}
		dec := json.NewDecoder(strings.NewReader(string(body)))
		dec.DisallowUnknownFields()
		var p admission.BrokerPolicy
		if dec.Decode(&p) != nil || dec.Decode(new(any)) != io.EOF {
			fail(400, "invalid advisory policy")
			return
		}
		if len(h.stockScopes) > 0 {
			err = h.store.ReplaceBrokerPolicyForHandoffs(r.Context(), p, h.commissionedRepositoryIDs(""))
		} else {
			id := ""
			if h.stockRepositoryHandoff != nil {
				id = h.stockRepositoryHandoff.handoff.RepositoryID()
			}
			err = h.store.ReplaceBrokerPolicyForHandoff(r.Context(), p, id)
		}
		if errors.Is(err, admission.ErrRepositoryUnlinkBlocked) {
			fail(422, "use repository lifecycle to unlink a saved repository; a detached pool needs zero limits and settled reservations, inventory and grants")
			return
		}
		if errors.Is(err, admission.ErrGroupMembership) {
			fail(422, "membership changes require a current, charge-free ledger for each affected member")
			return
		}
		if errors.Is(err, admission.ErrBrokerConflict) {
			fail(409, "policy changed; refresh and review")
			return
		}
		if errors.Is(err, admission.ErrDenied) {
			fail(400, "invalid advisory policy")
			return
		}
		if err != nil {
			fail(503, "save outcome unavailable; read policy before another edit")
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"saved": true, "revision": p.Revision + 1, "advisory_only": true})
	default:
		w.Header().Set("Allow", "GET, PUT")
		fail(405, "GET or PUT required")
	}
}
