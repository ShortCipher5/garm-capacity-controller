package main

import (
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

const maintenancePath = "/admin/api/v1/maintenance"

func (a *controlAccess) maintenance(inv *tier1writer.GuardedDirInventoryReconciler) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		c := admission.MaintenanceCommand{Generation: a.generation}
		if r.Method == http.MethodPost {
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 8192), &c) != nil || c.Generation != a.generation || len(c.Hosts) > 16 {
				w.WriteHeader(400)
				return
			}
			if c.Action != "preview" {
				if a.srv.Maintain(r.Context(), inv, leaf, c) != nil {
					w.WriteHeader(409)
					return
				}
				c = admission.MaintenanceCommand{Generation: a.generation}
			} else if len(c.Hosts) == 0 {
				w.WriteHeader(400)
				return
			}
		}
		v, e := a.srv.Store().MaintenancePlan(r.Context(), leaf, c, a.srv.TeamRoutes())
		if e != nil || !a.current(r.Context()) {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}
