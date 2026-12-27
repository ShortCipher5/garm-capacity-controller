package adminview

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
)

func (h *Handler) recordRetention(ctx context.Context, feed reportTiming) error {
	var points []admission.HistoryPoint
	if time.Now().Before(feed.Recorded.Expires) {
		for _, j := range feed.Recorded.Jobs {
			at, e := time.Parse(time.RFC3339Nano, j.CompletedAt)
			if e == nil && j.Conclusion != "" {
				points = append(points, admission.HistoryPoint{Class: "job", Subject: notify.Hash(recordedID(j)), Source: notify.Hash(j.Conclusion), Bucket: at.UTC().Format(time.DateOnly)})
			}
		}
	}
	if h.incidents != nil {
		for _, x := range h.incidents.Report().Rows {
			if x.Recovered != nil && !x.Unknown {
				points = append(points, admission.HistoryPoint{Class: "incident", Subject: notify.Hash([]any{x.ID, x.Opened}), Source: notify.Hash(x.Severity), Bucket: x.Recovered.UTC().Format(time.DateOnly)})
			}
		}
	}
	return h.store.RecordHistory(ctx, points)
}
func (h *Handler) HistoryOwners(ctx context.Context) map[string]any {
	out := map[string]any{"exports": "recipient custody · local downloads not retained", "protected": []string{"audit", "grants", "operation journals", "ownership and original charges", "seals", "release proofs", "trust receipts", "active investigations", "recovery copies"}, "backups": h.backups.LocalStatus(time.Now().UTC())}
	if h.observations != nil {
		v, e := h.observations.Retention(ctx)
		if e == nil {
			out["archive"] = v
		} else {
			out["archive"] = "unavailable"
		}
	}
	if h.reports != nil {
		st := h.reports.state.Load()
		out["reports"] = map[string]any{"samples": len(st.History.Samples), "limit": h.reports.config.Retain, "editions": len(st.Publications), "history_error": st.RetentionError, "interval_seconds": h.reports.config.Interval}
	}
	if h.incidents != nil {
		r := h.incidents.Report()
		out["incident_journal"] = len(r.Rows)
	}
	return out
}
