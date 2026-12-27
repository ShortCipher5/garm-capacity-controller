package adminview

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/delivery"
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"time"
)

func (h *Handler) DeliveryWorker(c *delivery.Config, site string, gen uint64, current func(context.Context) bool) (WorkerSpec, error) {
	spec := WorkerSpec{Name: "delivery", Owner: "Notification operator", Interval: 10, Timeout: 12}
	if c == nil {
		return spec, nil
	}
	box, err := delivery.Open(*c, site, gen, current, h.deliverySources)
	if err != nil {
		return spec, err
	}
	h.delivery = box
	spec.Enabled = true
	spec.Run = func(ctx context.Context) WorkerOutcome { return WorkerOutcome{Failure: box.Run(ctx)} }
	return spec, nil
}
func (h *Handler) Delivery() *delivery.Service { return h.delivery }

func (h *Handler) deliverySources() []delivery.Notice {
	now := time.Now().UTC()
	var notices []delivery.Notice
	if m := h.incidents; m != nil {
		m.mu.Lock()
		r := m.report
		policy := m.config.Routing
		until := r.Checked.Add(2 * m.config.interval())
		m.mu.Unlock()
		if !r.Unavailable && !now.Before(r.Routed) && now.Before(until) {
			for _, row := range r.Rows {
				d := row.Route
				if d.Key == "" || row.Unknown || row.Recovered != nil || row.Ack != "" || d.Policy != r.RoutingRevision || !now.Before(d.Next) {
					continue
				}
				// Re-evaluate the local schedule at dispatch, including quiet boundaries
				// that fall between monitor passes.
				if policy.Decide(r.Site, r.RoutingRevision, row.routeEvent(now), d).Key != d.Key {
					continue
				}
				summary := "Warning incident"
				if row.Severity == "critical" {
					summary = "Critical incident"
				}
				notices = append(notices, delivery.Notice{Key: d.Key, Kind: "incident", Recipient: d.Recipient, Audience: d.Owner, Revision: d.Policy, Summary: summary, At: d.Issued, Until: d.Next})
			}
		}
	}
	if w := h.reports; w != nil {
		state := w.state.Load()
		if state != nil && state.Error == "" && len(state.History.Samples) > 0 {
			sample := state.History.Samples[len(state.History.Samples)-1]
			revision := notify.Hash("operations/v1")
			notices = append(notices, delivery.Notice{Key: notify.Hash([]any{state.History.Site, revision, sample}), Kind: "report", Recipient: "operators", Audience: "fleet", Revision: revision, Summary: "Operations report available", At: sample.Ledger.At, Until: sample.Ledger.At.Add(time.Duration(w.config.Interval) * time.Second)})
		}
	}
	return append(notices, h.periodNotices(now)...)
}
