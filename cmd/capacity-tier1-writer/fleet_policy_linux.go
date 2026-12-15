//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"database/sql"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

type fleetPolicyStore interface {
	EnableCommissionedPool(context.Context, admission.Tier1WriterEnvelope, admission.FleetScopeChange) (int64, bool, error)
	ReadFleetPolicyReceipt(context.Context, uint64, string, string) (admission.FleetPolicyReceipt, error)
	MutateActiveHost(context.Context, admission.Tier1WriterEnvelope, admission.PolicyChange) (int64, bool, error)
	MutateActiveRepository(context.Context, admission.Tier1WriterEnvelope, admission.ActiveRepositoryChange) (int64, bool, error)
	ReplaceActiveBrokerPolicy(context.Context, admission.Tier1WriterEnvelope, admission.BrokerPolicy) (int64, bool, error)
	MutateActiveSizeProfile(context.Context, admission.Tier1WriterEnvelope, admission.ActiveSizeProfileChange) (int64, bool, error)
}

type fleetPolicyHandler struct {
	incidents    *adminview.IncidentMonitor
	current      func(context.Context) bool
	remap        func(context.Context, admission.Tier1WriterEnvelope, adminview.BrokerProfileSelection) (int64, bool, error)
	store        fleetPolicyStore
	generation   uint64
	operatorLeaf string
	tokenHash    [32]byte

	reviewEnroll func(context.Context, adminview.ActiveScopeEnrollmentDraft) (admission.ActiveScopeReview, error)
	enroll       func(context.Context, admission.Tier1WriterEnvelope, adminview.ActiveScopeEnrollmentDraft, string) (admission.ActiveScopeReceipt, bool, int64, error)
	reviewDetach func(context.Context, admission.ActiveScopeDetachment) (admission.ActiveScopeReview, error)
	detach       func(context.Context, admission.Tier1WriterEnvelope, admission.ActiveScopeDetachment) (admission.ActiveScopeReceipt, bool, int64, error)
	reload       func(context.Context) error
}

func (h *fleetPolicyHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	id, receiptPath := strings.CutPrefix(r.URL.Path, "/admin/api/v1/fleet-policy/receipts/")
	if (receiptPath && r.Method != http.MethodGet) || (!receiptPath && r.Method != http.MethodPost) {
		if receiptPath {
			w.Header().Set("Allow", "GET")
		} else {
			w.Header().Set("Allow", "POST")
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.TLS == nil || !r.TLS.HandshakeComplete || r.TLS.Version != tls.VersionTLS13 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	values := r.Header.Values("Authorization")
	presented := sha256.Sum256([]byte(r.Header.Get("Authorization")))
	if len(values) != 1 || subtle.ConstantTimeCompare(h.tokenHash[:], presented[:]) != 1 {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 || tier1writer.LeafFingerprint(r.TLS.VerifiedChains[0][0]) != h.operatorLeaf {
		http.Error(w, "The enrolled operator client certificate is required.", http.StatusForbidden)
		return
	}
	if receiptPath {
		if !isHex32(id) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		out, err := h.store.ReadFleetPolicyReceipt(r.Context(), h.generation, h.operatorLeaf, id)
		if errors.Is(err, sql.ErrNoRows) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
		return
	}
	if origin := r.Header.Values("Origin"); len(origin) != 1 || origin[0] != "https://"+r.Host {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if site := r.Header.Get("Sec-Fetch-Site"); site != "" && site != "same-origin" {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || media != "application/json" {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	}
	if r.URL.Path == "/admin/api/v1/incident-action" {
		var a adminview.IncidentAction
		if h.incidents == nil || h.current == nil || !h.current(r.Context()) || gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 2048), &a) != nil || a.Generation != h.generation || h.incidents.Acknowledge(a, h.operatorLeaf) != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	var req struct {
		Scope       *admission.FleetScopeChange        `json:"scope_change,omitempty"`
		OperationID string                             `json:"operation_id"`
		Generation  uint64                             `json:"generation"`
		Policy      *admission.BrokerPolicy            `json:"policy,omitempty"`
		Host        *admission.PolicyChange            `json:"host_change,omitempty"`
		Repository  *admission.ActiveRepositoryChange  `json:"repository_change,omitempty"`
		Mapping     *adminview.BrokerProfileSelection  `json:"pool_mapping,omitempty"`
		Profile     *admission.ActiveSizeProfileChange `json:"profile,omitempty"`
		Enrollment  *struct {
			Draft   adminview.ActiveScopeEnrollmentDraft `json:"draft"`
			Review  string                               `json:"review_sha256"`
			Confirm bool                                 `json:"confirm"`
		} `json:"scope_enrollment,omitempty"`
		Detachment *struct {
			Change  admission.ActiveScopeDetachment `json:"change"`
			Confirm bool                            `json:"confirm"`
		} `json:"scope_detachment,omitempty"`
		Reload bool `json:"reload_enrollments,omitempty"`
	}
	if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 262144), &req) != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	var count int
	for _, present := range []bool{req.Scope != nil, req.Profile != nil, req.Policy != nil, req.Host != nil, req.Repository != nil, req.Mapping != nil, req.Enrollment != nil, req.Detachment != nil, req.Reload} {
		if present {
			count++
		}
	}
	if count != 1 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if req.Generation != h.generation {
		w.WriteHeader(http.StatusConflict)
		return
	}
	fail := func(err error) {
		switch {
		case errors.Is(err, admission.ErrPolicyConflict), errors.Is(err, admission.ErrBrokerConflict), errors.Is(err, admission.ErrTier1WriterAuthority), errors.Is(err, admission.ErrTier1OperationConflict), errors.Is(err, admission.ErrActiveScopeConflict):
			w.WriteHeader(http.StatusConflict)
		case errors.Is(err, admission.ErrActiveScopeBlocked), errors.Is(err, admission.ErrTier1NotActivated), errors.Is(err, admission.ErrBrokerProfile), errors.Is(err, admission.ErrHostActivation), errors.Is(err, admission.ErrRepositoryResumeUnavailable), errors.Is(err, admission.ErrRepositoryNotLinked), errors.Is(err, admission.ErrRepositoryUnlinkBlocked), errors.Is(err, admission.ErrGroupMembership), errors.Is(err, admission.ErrDenied), errors.Is(err, admission.ErrProfile), errors.Is(err, admission.ErrProfileRetired):
			w.WriteHeader(http.StatusUnprocessableEntity)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if req.Reload {
		if h.reload == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		if err := h.reload(r.Context()); err != nil {
			fail(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]bool{"reloaded": true})
		return
	}
	if req.Enrollment != nil && !req.Enrollment.Confirm {
		if h.reviewEnroll == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		review, err := h.reviewEnroll(r.Context(), req.Enrollment.Draft)
		if err != nil {
			fail(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"preview": review})
		return
	}
	if req.Detachment != nil && !req.Detachment.Confirm {
		if h.reviewDetach == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		change := req.Detachment.Change
		change.Review = ""
		review, err := h.reviewDetach(r.Context(), change)
		if err != nil {
			fail(err)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"preview": review})
		return
	}
	if !isHex32(req.OperationID) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	env := admission.Tier1WriterEnvelope{Generation: req.Generation, OperationID: req.OperationID, Role: admission.Tier1RoleOperator, CallerFingerprint: h.operatorLeaf}
	var seq int64
	var replay bool
	var err error
	var scopeReceipt *admission.ActiveScopeReceipt
	switch {
	case req.Scope != nil:
		seq, replay, err = h.store.EnableCommissionedPool(r.Context(), env, *req.Scope)
	case req.Mapping != nil:
		if h.remap == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		seq, replay, err = h.remap(r.Context(), env, *req.Mapping)
	case req.Host != nil:
		seq, replay, err = h.store.MutateActiveHost(r.Context(), env, *req.Host)
	case req.Repository != nil:
		seq, replay, err = h.store.MutateActiveRepository(r.Context(), env, *req.Repository)
	case req.Policy != nil:
		seq, replay, err = h.store.ReplaceActiveBrokerPolicy(r.Context(), env, *req.Policy)
	case req.Enrollment != nil:
		if h.enroll == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		var receipt admission.ActiveScopeReceipt
		receipt, replay, seq, err = h.enroll(r.Context(), env, req.Enrollment.Draft, req.Enrollment.Review)
		scopeReceipt = &receipt
	case req.Detachment != nil:
		if h.detach == nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		var receipt admission.ActiveScopeReceipt
		receipt, replay, seq, err = h.detach(r.Context(), env, req.Detachment.Change)
		scopeReceipt = &receipt
	default:
		seq, replay, err = h.store.MutateActiveSizeProfile(r.Context(), env, *req.Profile)
	}
	if err != nil {
		fail(err)
		return
	}
	out := struct {
		tier1writer.MutationReceipt
		Scope *admission.ActiveScopeReceipt `json:"scope_receipt,omitempty"`
	}{MutationReceipt: tier1writer.MutationReceipt{OperationID: req.OperationID, Generation: req.Generation, Replayed: replay, AuditSequence: seq}, Scope: scopeReceipt}
	_ = json.NewEncoder(w).Encode(out)
}
