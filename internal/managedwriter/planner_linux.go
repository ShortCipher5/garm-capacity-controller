package managedwriter

import (
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedprojection"
)

func plannerPins(leaves []string, guardians map[[32]byte]GuardianStockReader, primary [32]byte) (map[[32]byte]bool, error) {
	if len(leaves) == 0 {
		return nil, nil
	}
	if len(leaves) != 2 || len(guardians) != 2 {
		return nil, managedgarm.ErrBoundary
	}
	pins := map[[32]byte]bool{}
	for _, s := range leaves {
		b, e := hex.DecodeString(s)
		if e != nil || len(b) != 32 || hex.EncodeToString(b) != s {
			return nil, managedgarm.ErrBoundary
		}
		k := [32]byte(b)
		if k == primary || k == ([32]byte{}) || pins[k] || guardians[k].Leaf != "" {
			return nil, managedgarm.ErrBoundary
		}
		pins[k] = true
	}
	return pins, nil
}

// Both host planners need the same complete competition snapshot. Reject
// unexpected inventory rather than hiding occupancy from either planner.
func plannerView(path string, raw []byte, guardians map[[32]byte]GuardianStockReader) ([]byte, error) {
	if len(guardians) != 2 {
		return nil, managedgarm.ErrBoundary
	}
	pins := map[string]managedprojection.PoolPin{}
	providers := map[string]bool{}
	for _, g := range guardians {
		pins[g.Pool] = g.PoolPin
		providers[g.Provider] = true
	}
	switch path {
	case "/api/v1/jobs":
		return managedprojection.FleetDemand(raw, path, nil, nil, pins)
	case "/api/v1/pools", "/api/v1/instances":
	default:
		return nil, managedgarm.ErrBoundary
	}
	var rows []struct {
		ID       string `json:"id"`
		Pool     string `json:"pool_id"`
		Provider string `json:"provider_name"`
		Repo     string `json:"repo_id"`
	}
	if len(raw) > 4<<20 || json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows) > 10000 {
		return nil, managedgarm.ErrBoundary
	}
	if path == "/api/v1/instances" {
		for _, r := range rows {
			p, ok := pins[r.Pool]
			if !ok || p.Provider != r.Provider {
				return nil, managedgarm.ErrBoundary
			}
		}
		return managedprojection.Instances(raw, providers)
	}
	if len(rows) != 2 || rows[0].ID == rows[1].ID {
		return nil, managedgarm.ErrBoundary
	}
	for _, r := range rows {
		p, ok := pins[r.ID]
		if !ok || p.Provider != r.Provider || p.Repository != r.Repo {
			return nil, managedgarm.ErrBoundary
		}
	}
	return managedprojection.FleetDemand(raw, path, nil, nil, pins)
}

func (h *Handler) servePlanner(w http.ResponseWriter, r *http.Request, fail func(int)) {
	path := r.URL.Path
	if r.Method != http.MethodGet || r.URL.ForceQuery || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || (path != "/api/v1/jobs" && path != "/api/v1/pools" && path != "/api/v1/instances") {
		fail(403)
		return
	}
	if h.session == nil {
		fail(503)
		return
	}
	var raw []byte
	var err error
	if path == "/api/v1/instances" {
		raw, err = h.session.ReadGuardianInstances(r.Context())
	} else {
		raw, err = h.session.ReadCollection(r.Context(), path)
	}
	if err == nil {
		raw, err = plannerView(path, raw, h.guardians)
	}
	if err != nil || r.Context().Err() != nil {
		fail(503)
		return
	}
	h.sourceHeaders(w)
	w.Write(raw)
}
