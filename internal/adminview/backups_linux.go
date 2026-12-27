package adminview

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/recoveryset"
	"time"
)

type BackupView struct {
	Version    int                `json:"version"`
	At         time.Time          `json:"observed_at"`
	Until      time.Time          `json:"valid_until"`
	Generation uint64             `json:"generation"`
	Worker     WorkerState        `json:"worker"`
	Status     recoveryset.Status `json:"status"`
}

func (h *Handler) BackupWorker(s *recoveryset.Service, gen uint64, current func(context.Context) bool) WorkerSpec {
	h.backups = s
	spec := WorkerSpec{Name: "backups", Owner: "Recovery custodian", Manual: true, Enabled: s != nil}
	if s != nil {
		spec.Interval, spec.Timeout = s.Config.Interval, s.Config.Timeout
		spec.Run = func(ctx context.Context) WorkerOutcome {
			at, err := s.Capture(ctx, gen, current)
			return WorkerOutcome{Source: at, Failure: err, Expiry: at.Add(time.Duration(s.Config.Loss) * time.Second)}
		}
	}
	return spec
}
func (h *Handler) backupView(ctx context.Context) (any, error) {
	w := h.workers.View(false)
	v := BackupView{Version: 1, At: w.At, Until: w.Until, Generation: w.Generation, Status: h.backups.Status(ctx, w.At)}
	for _, r := range w.Rows {
		if r.Name == "backups" {
			v.Worker = r
			return v, nil
		}
	}
	return nil, ErrConfiguration
}
