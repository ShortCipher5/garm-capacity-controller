//go:build linux

package managedwriter

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedprojection"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
)

func (h *Handler) serveSiteAssignments(w http.ResponseWriter, r *http.Request) {
	raw, err := h.session.ReadCollection(r.Context(), "/api/v1/pools")
	if err != nil {
		http.Error(w, "complete managed assignments unavailable", http.StatusServiceUnavailable)
		return
	}
	projected, err := projectCompleteSite(raw, h.providers, h.repositories, h.pools)
	if err != nil {
		http.Error(w, "complete managed assignments unavailable", http.StatusServiceUnavailable)
		return
	}
	if h.siteGuard == "" || h.siteEpoch == 0 || r.Context().Err() != nil {
		http.Error(w, "complete managed assignments unavailable", http.StatusServiceUnavailable)
		return
	}
	h.sourceHeaders(w)
	w.Header().Set(managedsource.SiteGuardHeader, h.siteGuard)
	w.Header().Set(managedsource.SiteEpochHeader, strconv.FormatUint(h.siteEpoch, 10))
	_, _ = w.Write(projected)
}

func projectCompleteSite(raw []byte, providers, repos, pools map[string]bool) ([]byte, error) {
	var all, scoped []json.RawMessage
	if len(raw) > 4<<20 || json.Unmarshal(raw, &all) != nil || len(all) != len(pools) || len(all) == 0 || len(all) > 128 {
		return nil, managedgarm.ErrBoundary
	}
	view, err := managedprojection.Demand(raw, "/api/v1/pools", providers, repos)
	if err != nil || json.Unmarshal(view, &scoped) != nil || len(scoped) != len(all) {
		return nil, managedgarm.ErrBoundary
	}
	seen := make(map[string]bool, len(pools))
	for _, raw := range scoped {
		var row struct {
			ID           string `json:"id"`
			Organization string `json:"org_id"`
			Enterprise   string `json:"enterprise_id"`
		}
		if json.Unmarshal(raw, &row) != nil || !pools[row.ID] || seen[row.ID] || row.Organization != "" || row.Enterprise != "" {
			return nil, managedgarm.ErrBoundary
		}
		seen[row.ID] = true
	}
	return view, nil
}

const siteAssignmentsPath = managedsource.SiteAssignmentsPath

func (h *Handler) serveSiteCollector(w http.ResponseWriter, r *http.Request, fail func(int)) {
	if r.Method != http.MethodGet || r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.URL.ForceQuery {
		fail(http.StatusForbidden)
		return
	}
	switch r.URL.Path {
	case siteAssignmentsPath:
		w.Header().Set(managedsource.SiteCollectorHeader, "readonly-v1")
		h.serveSiteAssignments(w, r)
	case "/api/v1/instances":
		h.serveInventory(w, r)
	case "/api/v1/pools", "/api/v1/jobs":
		h.serveDemand(w, r)
	default:
		fail(http.StatusForbidden)
	}
}
