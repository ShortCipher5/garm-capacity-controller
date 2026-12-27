package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const outstandingPath = "/admin/api/v1/outstanding"

// Read-only reports share the overview credential and bounded response policy.
func (h *Handler) serveReport(w http.ResponseWriter, r *http.Request, read func(context.Context) (any, error)) {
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
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	view, err := read(ctx)
	if err != nil {
		switch {
		case errors.Is(err, admission.ErrOutstandingChanged):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, admission.ErrOutstandingQuery):
			w.WriteHeader(http.StatusBadRequest)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		return
	}
	data, err := json.Marshal(view)
	if err != nil || len(data) > 2<<20 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(data)
}

func reportParams(r *http.Request, allowed ...string) (url.Values, error) {
	if len(r.URL.RawQuery) > 2048 {
		return nil, admission.ErrOutstandingQuery
	}
	params, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, admission.ErrOutstandingQuery
	}
	for key, values := range params {
		valid := false
		for _, a := range allowed {
			if a == key {
				valid = true
				break
			}
		}
		if !valid || len(values) != 1 {
			return nil, admission.ErrOutstandingQuery
		}
	}
	return params, nil
}

func (h *Handler) serveOutstanding(w http.ResponseWriter, r *http.Request) {
	h.serveReport(w, r, func(ctx context.Context) (any, error) {
		p, err := reportParams(r, "identity", "host", "state", "sort", "revision", "offset")
		if err != nil {
			return nil, err
		}
		q := admission.OutstandingQuery{Identity: p.Get("identity"), Host: p.Get("host"), State: p.Get("state"), Sort: p.Get("sort"), Revision: p.Get("revision")}
		if p.Has("offset") {
			q.Offset, err = strconv.Atoi(p.Get("offset"))
			if err != nil {
				return nil, admission.ErrOutstandingQuery
			}
		}
		return h.store.ReadOutstanding(ctx, q)
	})
}
