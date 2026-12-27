package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

const sizingPath = "/admin/api/v1/sizing"

func sizingInput(s *tier1writer.Server, jobs *demandobserver.FleetJobSources, c admission.SizingConfig, gen uint64, leaf string) admission.SizingInput {
	in := admission.SizingInput{Config: c, Generation: gen, Actor: leaf, Routes: s.TeamRoutes()}
	if r := jobs.HistoryReader(); r != nil && r.LifetimeActive() {
		in.Source = r.SourceID()
		in.Repositories = r.Repositories()
	}
	return in
}
func (a *controlAccess) sizing(jobs *demandobserver.FleetJobSources, c admission.SizingConfig) controlAction {
	return func(w http.ResponseWriter, r *http.Request, leaf string) {
		ctx := r.Context()
		store := a.srv.Store()
		in := sizingInput(a.srv, jobs, c, a.generation, leaf)
		if r.Method == http.MethodPost {
			var command struct {
				Action     string `json:"action"`
				Review     string `json:"review"`
				Generation uint64 `json:"generation"`
				Operation  string `json:"operation"`
			}
			if gatewayrpc.Decode(http.MaxBytesReader(w, r.Body, 4096), &command) != nil || command.Generation != a.generation || command.Review == "" {
				w.WriteHeader(400)
				return
			}
			switch command.Action {
			case "approve":
				if store.ApproveSizing(ctx, in, command.Operation, command.Review) != nil {
					w.WriteHeader(409)
					return
				}
			case "stop":
				if store.MonitorSizing(ctx, in, command.Review) != nil {
					w.WriteHeader(409)
					return
				}
			default:
				w.WriteHeader(400)
				return
			}
		}
		v, e := store.ReadSizing(ctx, in)
		if e != nil || !a.current(ctx) {
			w.WriteHeader(503)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"view": v})
	}
}

func watchSizing(ctx context.Context, s *tier1writer.Server, jobs *demandobserver.FleetJobSources, c *admission.SizingConfig, gen uint64, leaf string, current func(context.Context) bool) {
	if c == nil {
		return
	}
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			call, cancel := context.WithTimeout(ctx, 15*time.Second)
			if current(call) {
				if e := s.Store().MonitorSizing(call, sizingInput(s, jobs, *c, gen, leaf), ""); e != nil {
					log.Print("Profile trial supervision unavailable. Check operator authority and sizing evidence.")
				}
			}
			cancel()
			timer.Reset(30 * time.Second)
		}
	}
}
