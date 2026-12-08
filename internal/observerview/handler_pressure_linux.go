//go:build linux

package observerview

import (
	"context"
	"encoding/json"
)

// SetPressureDashboard optionally attaches an already-constructed passive
// pressure view to the existing authenticated observer response. Call only
// during startup, before serving requests, like other Handler setters. Nil or
// empty leaves the old wire unchanged. This method does not start a poller.
func (h *Handler) SetPressureDashboard(d *PressureDashboard) {
	h.encodePressure = nil
	if d == nil || len(d.hosts) == 0 {
		return
	}
	h.encodePressure = func(ctx context.Context, enc *json.Encoder, s Snapshot) error {
		return enc.Encode(struct {
			Snapshot
			HostPressure pressureSnapshotJSON `json:"host_pressure"`
		}{Snapshot: s, HostPressure: pressureSnapshotJSON{ctx: ctx, dashboard: d}})
	}
}

type pressureSnapshotJSON struct {
	ctx       context.Context
	dashboard *PressureDashboard
}

// MarshalJSON asks the passive projection for current rows during response
// serialization, after stock/guest work and encoding their fields. This keeps
// a reading from surviving a request delay past its review or elapsed lease.
// This is not a lease on network delivery; each visible sample includes its
// wall-clock expiry so a client can hide it while retaining an older response.
func (s pressureSnapshotJSON) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.dashboard.Snapshot(s.ctx))
}
