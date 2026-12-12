package managedwriter

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedfleet"
	"net/http"
)

func (h *Handler) serveInventory(w http.ResponseWriter, r *http.Request) {
	view, e := managedfleet.Open(h.additionalScopesFile, "", h.pools)
	if e != nil {
		http.Error(w, "managed inventory unavailable", http.StatusServiceUnavailable)
		return
	}
	raw, err := h.session.ReadInstances(r.Context())
	if err == nil {
		raw, err = view.Instances(raw, h.providers)
	}
	if err != nil || !view.Current() {
		http.Error(w, "managed inventory unavailable", http.StatusServiceUnavailable)
		return
	}
	h.sourceHeaders(w)
	w.WriteHeader(http.StatusOK)
	w.Write(raw)
}
