package main

import (
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"net/http"
)

const recoveryPath = "/admin/api/v1/runner-recovery"

func (a *controlAccess) recovery(enabled bool) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		offset := 0
		if r.Method == http.MethodPost {
			var c admission.RecoveryCommand
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &c) != nil || c.Generation != a.generation {
				w.WriteHeader(400)
				return
			}
			if c.Action == "page" {
				offset = c.Offset
			} else if !enabled || a.srv.Store().ControlRecovery(r.Context(), leaf, c) != nil {
				w.WriteHeader(409)
				return
			}
		}
		view, e := a.srv.Store().RecoveryPlan(r.Context(), a.generation, leaf, offset)
		if e != nil || !a.current(r.Context()) {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"enabled": enabled, "view": view})
	}
}
