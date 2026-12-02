package adminview

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const repositoryOriginalAckRecoveryPath = "/admin/api/v1/garm/repository-original-ack-readback"

type originalRegistrationRecoveryPort interface {
	originalRegistrationRecoveryID() string
	confirmOriginalRegistrationRecovery(context.Context, string) error
}

// EnableOriginalRegistrationRecovery authorizes only a local journal update.
// It reuses the management credential validation but does not enable any
// broader operator write surface, even on an otherwise read-only installation.
func (h *Handler) EnableOriginalRegistrationRecovery(token string) error {
	r, ok := h.garm.(originalRegistrationRecoveryPort)
	if !ok || r.originalRegistrationRecoveryID() == "" || h.garmWrites || h.garmOriginalAckRecovery {
		return ErrConfiguration
	}
	if err := h.configureManagementCredential(token); err != nil {
		return err
	}
	h.garmOriginalAckRecovery = true
	return nil
}

// A zero declared length does not mean that a HTTP/2 request stream already
// ended. Confirm one bounded clean EOF without parsing any incoming values.
func originalRegistrationBodyEmpty(w http.ResponseWriter, r *http.Request) bool {
	if len(r.Trailer) != 0 || r.Context().Err() != nil {
		return false
	}
	if r.Body == nil || r.Body == http.NoBody {
		return true
	}
	until := time.Now().Add(250 * time.Millisecond)
	if d, ok := r.Context().Deadline(); ok && d.Before(until) {
		until = d
	}
	guard := http.NewResponseController(w)
	if !time.Now().Before(until) || guard.SetReadDeadline(until) != nil {
		return false
	}
	var one [1]byte
	n, err := r.Body.Read(one[:])
	clearErr := guard.SetReadDeadline(time.Time{})
	return n == 0 && err == io.EOF && clearErr == nil && time.Now().Before(until) &&
		r.Context().Err() == nil && len(r.Trailer) == 0
}

func (h *Handler) serveOriginalRegistrationRecovery(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	fail := func(code int, message string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
	}
	service, ok := h.garm.(originalRegistrationRecoveryPort)
	if !ok || !h.garmOriginalAckRecovery || h.garmWrites || service.originalRegistrationRecoveryID() == "" {
		fail(http.StatusNotFound, "repository recovery unavailable")
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		fail(http.StatusMethodNotAllowed, "POST required")
		return
	}
	if !adminAuthenticated(r, h.writeHash) {
		fail(http.StatusUnauthorized, "management token rejected")
		return
	}
	if !sameOrigin(r) {
		fail(http.StatusForbidden, "same origin required")
		return
	}
	if r.URL.EscapedPath() != r.URL.Path || r.URL.ForceQuery || r.URL.RawQuery != "" ||
		r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		fail(http.StatusBadRequest, "unexpected request input")
		return
	}
	fixedID := service.originalRegistrationRecoveryID()
	condition := r.Header.Values("If-Match")
	if len(condition) != 1 || condition[0] != `"`+fixedID+`"` {
		fail(http.StatusPreconditionFailed, "refresh and review the configured original operation")
		return
	}
	if !originalRegistrationBodyEmpty(w, r) {
		fail(http.StatusBadRequest, "unexpected request input")
		return
	}
	select {
	case h.remoteFlight <- struct{}{}:
		defer func() { <-h.remoteFlight }()
	default:
		fail(http.StatusConflict, "another Garm change is in progress")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 6*time.Second)
	defer cancel()
	if err := service.confirmOriginalRegistrationRecovery(ctx, fixedID); err != nil || ctx.Err() != nil {
		fail(http.StatusServiceUnavailable, "no exact acknowledgement readback confirmed; refresh journal status")
		return
	}
	_ = json.NewEncoder(w).Encode(struct {
		Recorded          bool `json:"recorded_original_ack_readback"`
		ActivationAllowed bool `json:"activation_allowed"`
	}{Recorded: true})
}
