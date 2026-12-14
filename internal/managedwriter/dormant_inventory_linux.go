//go:build linux

package managedwriter

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// No runner metadata is projected, disclosed or silently dropped. This
// first-commissioning read is available only for a fixed two-pool private
// read-only service and a completely empty raw stock instance collection.
func (h *Handler) serveDormantInventory(w http.ResponseWriter, r *http.Request, fail func(int)) {
	if h.dormantStock022SHA256 == "" || !h.readOnly || h.siteAssignments || h.additionalScopesFile != "" ||
		len(h.pools) != 2 || len(h.repositories) != 2 || len(h.providers) == 0 || len(h.providers) > 2 {
		fail(http.StatusForbidden)
		return
	}
	scope := managedsource.DormantScope{Pools: scopeKeys(h.pools), Providers: scopeKeys(h.providers), Repositories: scopeKeys(h.repositories)}
	raw, pools, err := h.session.ReadDormantStock022(r.Context(), h.dormantStock022SHA256, scope.Pools)
	if err != nil || !exactEmptyStockArray(raw) {
		fail(http.StatusConflict)
		return
	}
	out := managedsource.DormantStock022{ExecutableSHA256: h.dormantStock022SHA256, Scope: scope, Pools: make([]json.RawMessage, 2)}
	seenRepo := map[string]bool{}
	for i, p := range pools {
		normalized, err := stockidentity.NormalizeDormantStock022(p)
		f, parseErr := stockidentity.ParseFacts(normalized)
		if err != nil || parseErr != nil || f.Pool != scope.Pools[i] || !h.repositories[f.Repository] || !h.providers[f.Provider] || seenRepo[f.Repository] {
			fail(http.StatusConflict)
			return
		}
		seenRepo[f.Repository] = true
		out.Pools[i] = normalized
	}
	h.sourceHeaders(w)
	_ = json.NewEncoder(w).Encode(out)
}

func exactEmptyStockArray(raw []byte) bool {
	raw = bytes.Trim(raw, " \t\r\n")
	return len(raw) >= 2 && raw[0] == '[' && raw[len(raw)-1] == ']' && len(bytes.Trim(raw[1:len(raw)-1], " \t\r\n")) == 0
}

func scopeKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
