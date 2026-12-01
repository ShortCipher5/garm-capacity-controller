package adminview

import (
	"context"
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
)

// StockApplyViewSource is the separately authorized read-only owner path to
// the durable stock-apply controller state. It renders state only: it can
// never record, dispatch, resolve, withdraw or pause operations.
type StockApplyViewSource interface {
	StockApplyView(ctx context.Context) (brokerinput.StockApplyView, error)
}

// SetStockApplyViewSource connects the durable controller view; never an
// activation switch. Configure once before serving requests. A missing source
// leaves the route unconfigured, exactly like the other optional sources.
func (h *Handler) SetStockApplyViewSource(source StockApplyViewSource) { h.stockApply = source }

func (h *Handler) serveStockApply(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	view, err := h.stockApply.StockApplyView(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data, err := json.Marshal(view)
	if err != nil || len(data) > 2<<20 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(append(data, '\n'))
}
