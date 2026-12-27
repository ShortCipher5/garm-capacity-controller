package main

import (
	"encoding/json"
	"errors"
	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const documentPath = "/admin/api/v1/fleet-document"

func (a *controlAccess) documents(monitor bool, h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		store := a.srv.Store()
		if r.Method == http.MethodGet {
			v, err := store.ExportFleet(r.Context(), a.generation, leaf, a.srv.TeamRoutes(), monitor)
			if err != nil || !a.current(r.Context()) {
				w.WriteHeader(503)
				return
			}
			_ = json.NewEncoder(w).Encode(v)
			return
		}
		var edit admission.FleetEdit
		var desired admission.FleetDocument
		if gatewayrpc.Decode(r.Body, &edit) != nil || edit.Generation != a.generation || len(edit.Document) > 440<<10 || edit.Document != "" && gatewayrpc.Decode(strings.NewReader(edit.Document), &desired) != nil {
			w.WriteHeader(400)
			return
		}
		preview := edit
		preview.Impact = nil
		preview.Review = ""
		diff, err := store.ReviewFleet(r.Context(), leaf, preview, desired, a.srv.TeamRoutes(), monitor)
		var impact admission.Impact
		if err == nil {
			impact, err = h.CompareFleet(r.Context(), edit, diff)
			if err == nil {
				diff.BindImpact(impact.Pin)
				if !a.current(r.Context()) {
					err = admission.ErrBrokerConflict
				}
				if edit.Review != "" && err == nil {
					if edit.Review != diff.Review || edit.Impact == nil || edit.Scenario != nil {
						err = admission.ErrBrokerConflict
					} else {
						diff, err = store.ReviewFleet(r.Context(), leaf, edit, desired, a.srv.TeamRoutes(), monitor)
					}
				}
			}
		}
		if err != nil {
			switch {
			case errors.Is(err, admission.ErrUncertain):
				w.WriteHeader(503)
			case errors.Is(err, admission.ErrBrokerConflict):
				w.WriteHeader(409)
			default:
				w.WriteHeader(422)
			}
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"impact": impact, "diff": diff, "committed": edit.Review != "", "operation": edit.Operation})
	}
}

const advicePath = "/admin/api/v1/recommendations"

func (a *controlAccess) advice(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var c *adminview.AdviceCommand
		if r.Method == http.MethodPost {
			c = new(adminview.AdviceCommand)
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), c) != nil || !a.current(r.Context()) {
				w.WriteHeader(400)
				return
			}
		}
		v, err := h.Advice(r.Context(), a.generation, leaf, a.srv.TeamRoutes(), c)
		if err != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const predictionPath = "/admin/api/v1/prediction"

func (a *controlAccess) prediction(h *adminview.Handler, c adminview.PredictionConfig) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		if r.Method == http.MethodPost {
			var req admission.PredictionVote
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &req) != nil || !a.current(r.Context()) || h.PredictionAction(r.Context(), leaf, a.generation, c, req) != nil {
				w.WriteHeader(409)
				return
			}
		}
		v, err := h.Prediction(r.Context(), a.generation, c)
		if err != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const sharingPath = "/admin/api/v1/sharing"

func (a *controlAccess) sharing(h *adminview.Handler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		if r.Method != http.MethodGet {
			w.WriteHeader(405)
			return
		}
		v, err := h.SharingReview(r.Context())
		if err != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": map[string]any{"generation": a.generation, "sharing": v}})
	}
}

const trialPath = "/admin/api/v1/policy-trial"

func (a *controlAccess) trial(h *adminview.Handler, rules *admission.TrialRules) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var c *adminview.TrialAction
		if r.Method == http.MethodPost {
			c = new(adminview.TrialAction)
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), c) != nil || !a.current(r.Context()) {
				w.WriteHeader(400)
				return
			}
		}
		v, err := h.Trial(r.Context(), a.generation, leaf, rules, c)
		if err != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const bulkPath = "/admin/api/v1/bulk"

func (a *controlAccess) bulk(h *adminview.Handler, monitor bool, keys admission.EvidenceKeys) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var c *admission.BulkCommand
		if r.Method == http.MethodPost {
			c = new(admission.BulkCommand)
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 64<<10), c) != nil {
				w.WriteHeader(400)
				return
			}
		}
		v, e := a.srv.Store().Bulk(r.Context(), a.generation, leaf, c, keys, a.srv.TeamRoutes(), monitor, h.CompareFleet)
		if e != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

const upgradePath = "/admin/api/v1/upgrade"

func (a *controlAccess) upgrade(h *adminview.Handler, keys admission.EvidenceKeys) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		var c *admission.UpgradeCommand
		if r.Method == http.MethodPost {
			c = new(admission.UpgradeCommand)
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 128<<10), c) != nil {
				w.WriteHeader(400)
				return
			}
		}
		gate := h.UpgradeGate(r.Context(), a.generation)
		v, e := a.srv.Store().Upgrade(r.Context(), gate, leaf, c, keys)
		if e != nil || !a.current(r.Context()) {
			w.WriteHeader(409)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}
