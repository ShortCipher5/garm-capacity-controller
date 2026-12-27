package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const documentPath = "/admin/api/v1/fleet-document"

func (a *controlAccess) documents(monitor bool) controlAction {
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
		diff, err := store.ReviewFleet(r.Context(), leaf, edit, desired, a.srv.TeamRoutes(), monitor)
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
		_ = json.NewEncoder(w).Encode(map[string]any{"diff": diff, "committed": edit.Review != "", "operation": edit.Operation})
	}
}
