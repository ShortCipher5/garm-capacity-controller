package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

const observationPath = "/admin/api/v1/observations"

// SetObservations is for the full fleet reader only. Do not enable this on
// a repository-specific or job-usage listener.
func (h *Handler) SetObservations(a *observations.Archive) { h.observations = a }

func (h *Handler) serveObservations(w http.ResponseWriter, r *http.Request) {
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
	if h.observations == nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	f, ok := observationFilter(r.URL.RawQuery)
	if !ok {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	timeout := 5 * time.Second
	if f.Accounting {
		timeout = 15 * time.Second
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	page, err := h.observations.Query(ctx, f)
	if errors.Is(err, observations.ErrInvalid) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data, err := json.Marshal(page)
	if err != nil || len(data) > 2<<20 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(data)
}

func observationFilter(raw string) (observations.Filter, bool) {
	var f observations.Filter
	q, err := url.ParseQuery(raw)
	if err != nil || len(raw) > 4096 {
		return f, false
	}
	for key, values := range q {
		if len(values) != 1 || values[0] == "" {
			return f, false
		}
		v := values[0]
		switch key {
		case "repository":
			f.Repository = v
		case "server":
			f.Server = v
		case "job_id":
			f.JobID = v
		case "group":
			f.Group = v
		case "kind":
			f.Kind = v
		case "workflow":
			f.Workflow = v
		case "profile":
			f.Profile = v
		case "request_id":
			f.RequestID = v
		case "accounting":
			if v != "true" {
				return f, false
			}
			f.Accounting = true
		case "coverage":
			if v != "true" && v != "false" {
				return f, false
			}
			f.Coverage = v == "true"
		case "synthetic":
			if v != "true" && v != "false" {
				return f, false
			}
			b := v == "true"
			f.Synthetic = &b
		case "before":
			f.Before, err = strconv.ParseInt(v, 10, 64)
			if f.Before <= 0 {
				return f, false
			}
		case "limit":
			f.Limit, err = strconv.Atoi(v)
			if f.Limit <= 0 {
				return f, false
			}
		case "from", "until":
			at, parseErr := time.Parse(time.RFC3339Nano, v)
			if parseErr != nil || at.IsZero() {
				return f, false
			}
			if key == "from" {
				f.From = at
			} else {
				f.Until = at
			}
		default:
			return f, false
		}
		if err != nil {
			return f, false
		}
	}
	return f, true
}
