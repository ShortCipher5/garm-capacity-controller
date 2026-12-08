package observerview

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostpressurehistory"
)

const historyPath = Path + "/host-pressure-history"

const (
	historyLimit  = 120
	historyWindow = time.Hour
	historyGap    = time.Minute
)

// SetHostPressureHistoryLookup installs the deployment-owned active recorder
// directory. Call only at startup, before serving. Nil leaves the route absent.
func (h *Handler) SetHostPressureHistoryLookup(lookup hostpressurehistory.ActiveLookup) {
	h.pressureHistory = lookup
}

type historyMeasurement struct {
	Available bool   `json:"available"`
	Value     uint64 `json:"value"`
}

type historyPoint struct {
	ObservedAt                time.Time          `json:"observedAt"`
	MemoryAvailableBytes      historyMeasurement `json:"memoryAvailableBytes"`
	MemoryFullAvg10Hundredths historyMeasurement `json:"memoryFullAvg10Hundredths"`
	IOFullAvg10Hundredths     historyMeasurement `json:"ioFullAvg10Hundredths"`
	HasPredecessor            bool               `json:"hasPredecessor"`
	ReceiptGap                bool               `json:"receiptGap"`
	BootChanged               bool               `json:"bootChanged"`
}

type historyResponse struct {
	Version int            `json:"version"`
	Host    string         `json:"host"`
	Points  []historyPoint `json:"points"`
}

func historyHost(raw string) (string, bool) {
	host, ok := strings.CutPrefix(raw, "host=")
	return host, ok && len(host) <= 63 && hostID.MatchString(host)
}

// Called only after the observer's existing bearer and concurrency checks.
func (h *Handler) servePressureHistory(w http.ResponseWriter, r *http.Request, host string) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	points, err := hostpressurehistory.ReadActiveProjection(ctx, h.pressureHistory, host,
		time.Now().UTC().Add(-historyWindow), historyLimit, historyGap)
	if err != nil || ctx.Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	out := historyResponse{Version: 1, Host: host, Points: make([]historyPoint, 0, len(points))}
	for _, p := range points {
		memory := historyMeasurement(p.MemoryAvailableBytes)
		if memory.Value > 1<<53-1 {
			memory = historyMeasurement{}
		}
		out.Points = append(out.Points, historyPoint{
			ObservedAt: p.ObservedAt, MemoryAvailableBytes: memory,
			MemoryFullAvg10Hundredths: historyMeasurement(p.MemoryFullAvg10Hundredths),
			IOFullAvg10Hundredths:     historyMeasurement(p.IOFullAvg10Hundredths),
			HasPredecessor:            p.HasPredecessor, ReceiptGap: p.ReceiptGap, BootChanged: p.BootChanged,
		})
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}
