package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const fleetObservationPath = "/admin/api/v1/server-observations/"

func (h *Handler) serveFleetObservations(w http.ResponseWriter, r *http.Request) {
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
	host := strings.TrimPrefix(r.URL.Path, fleetObservationPath)
	if strings.Contains(host, "/") || !managementText(host, 256) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	since, until, limit, ok := fleetObservationWindow(r.URL.RawQuery, now)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	points := []admission.FleetObservation{}
	if !since.After(until) {
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		var err error
		points, err = h.store.FleetHistory(ctx, host, since, until, limit)
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
	}
	for i := range points {
		points[i].OSBindingSequence = 0
		points[i].RunnerHostEpoch = nil
	}
	data, err := json.Marshal(points)
	if err != nil || len(data) > 2<<20 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(data)
}

func fleetObservationWindow(raw string, now time.Time) (since, until time.Time, limit int, ok bool) {
	values, err := url.ParseQuery(raw)
	if err != nil {
		return time.Time{}, time.Time{}, 0, false
	}
	since, until, limit = now.Add(-admission.FleetObservationRetention), now, 500
	for key, entries := range values {
		if len(entries) != 1 || entries[0] == "" {
			return time.Time{}, time.Time{}, 0, false
		}
		if key == "limit" {
			limit, err = strconv.Atoi(entries[0])
			if err != nil || limit < 1 || limit > 1000 {
				return time.Time{}, time.Time{}, 0, false
			}
			continue
		}
		at, err := time.Parse(time.RFC3339Nano, entries[0])
		if err != nil || at.IsZero() {
			return time.Time{}, time.Time{}, 0, false
		}
		switch key {
		case "since":
			since = at
		case "until":
			until = at
		default:
			return time.Time{}, time.Time{}, 0, false
		}
	}
	if values.Has("since") && values.Has("until") && since.After(until) {
		return time.Time{}, time.Time{}, 0, false
	}
	if cutoff := now.Add(-admission.FleetObservationRetention); since.Before(cutoff) {
		since = cutoff
	}
	if until.After(now) {
		until = now
	}
	return since, until, limit, true
}
