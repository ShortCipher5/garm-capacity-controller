package adminview

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
	"time"
)

type PolicyChange struct {
	At       time.Time `json:"at"`
	Revision string    `json:"revision"`
	Previous string    `json:"previous,omitempty"`
	Rules    int       `json:"rules"`
}
type RouteChange struct {
	ID       uint64          `json:"id"`
	At       time.Time       `json:"at"`
	Action   string          `json:"action"`
	Operator string          `json:"operator,omitempty"`
	Cancel   string          `json:"cancelled,omitempty"`
	Decision notify.Decision `json:"decision"`
}

func (row Incident) routeEvent(at time.Time) notify.Event {
	e := notify.Event{ID: row.ID, Scope: row.Scope, Kind: row.Rule, Severity: row.Severity, Opened: row.Opened, At: at, Assigned: row.Assigned, Unknown: row.Unknown, Recovered: row.Recovered != nil, Ack: row.Acknowledged}
	// Legacy journals record the note without an acknowledgement time.
	if row.Ack != "" && e.Ack.IsZero() {
		e.Ack = row.Opened
	}
	for _, until := range []*time.Time{row.Muted, row.MaintenanceUntil} {
		if until != nil && until.After(e.Muted) {
			e.Muted = *until
		}
	}
	if row.Workload != nil && row.Workload.Synthetic {
		e.Unknown = true
	}
	return e
}

// Run while holding the incident journal lock. All replacement slices and
// decisions are private until the incident and cancellation commit together.
func (m *IncidentMonitor) route(r *IncidentReport, at time.Time, changed uint64, action, operator string) {
	policy := m.config.Routing
	revision := notify.Hash(policy)
	if r.RoutingRevision != revision {
		r.RuleChanges = append(append([]PolicyChange{}, r.RuleChanges...), PolicyChange{at, revision, r.RoutingRevision, len(policy.Rules)})
		r.RuleChanges = r.RuleChanges[max(0, len(r.RuleChanges)-64):]
		r.RoutingRevision = revision
	}
	r.RouteChanges = append([]RouteChange{}, r.RouteChanges...)
	for i := range r.Rows {
		row := &r.Rows[i]
		if changed != 0 && row.ID != changed || row.Recovered != nil && row.Route.Reason == "recovered" {
			continue
		}
		old := row.Route
		e := row.routeEvent(at)
		row.Route = policy.Decide(r.Site, revision, e, old)
		if old == row.Route && changed == 0 {
			continue
		}
		log := RouteChange{ID: row.ID, At: at, Action: action, Operator: operator, Decision: row.Route}
		if old.Key != "" && old.Key != row.Route.Key {
			log.Cancel = old.Key
		}
		r.RouteChanges = append(r.RouteChanges, log)
	}
	r.RouteChanges = r.RouteChanges[max(0, len(r.RouteChanges)-256):]
	r.Routed = at
}
