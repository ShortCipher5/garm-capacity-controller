package adminview

import (
	"context"
	"net/http"
)

// GuardCurrentResponse rechecks the caller's current read authority at the
// response boundary. Its caller must already have authorized the request.
func GuardCurrentResponse(w http.ResponseWriter, current func() bool) http.ResponseWriter {
	return &authorityResponse{ResponseWriter: w, current: current}
}

type authorityResponse struct {
	http.ResponseWriter
	current       func() bool
	started, held bool
}

func (r *authorityResponse) WriteHeader(code int) {
	if r.started {
		return
	}
	r.started = true
	if !r.current() {
		r.held = true
		r.Header().Del("Content-Length")
		r.Header().Del("Location")
		r.Header().Del("ETag")
		r.Header().Del("X-Overview-Scope")
		r.Header().Del("X-Overview-At")
		code = http.StatusServiceUnavailable
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *authorityResponse) Write(body []byte) (int, error) {
	if !r.started {
		r.WriteHeader(http.StatusOK)
	}
	if r.held || !r.current() {
		return 0, context.Canceled
	}
	return r.ResponseWriter.Write(body)
}
