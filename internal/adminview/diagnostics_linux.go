package adminview

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diagnostic"
	"slices"
	"strings"
	"time"
)

type DiagnosticCommand struct {
	Generation uint64 `json:"generation"`
	Operation  string `json:"operation"`
	Action     string `json:"action"`
	Review     string `json:"review"`
	Selection  string `json:"selection"`
	Target     string `json:"target"`
	Incident   uint64 `json:"incident"`
	Start      int64  `json:"from_ms"`
	End        int64  `json:"through_ms"`
}
type DiagnosticSummary struct {
	Manifest diagnostic.Manifest `json:"manifest"`
	Checksum string              `json:"checksum"`
	Review   string              `json:"review"`
	Size     int                 `json:"size"`
	Checks   int                 `json:"checks"`
	Workers  int                 `json:"workers"`
	Events   int                 `json:"events"`
	Gaps     []string            `json:"omissions"`
}
type diagnosticPreview struct {
	summary    DiagnosticSummary
	actor      string
	generation uint64
	head       int64
	raw        []byte
}

func (h *Handler) PreviewDiagnostic(ctx context.Context, actor string, c DiagnosticCommand) (DiagnosticSummary, error) {
	invalid := func() (DiagnosticSummary, error) { return DiagnosticSummary{}, diagnostic.Invalid }
	if c.Action != "preview" || c.Review != "" || len(c.Target) > 128 || c.Start <= 0 || c.End <= c.Start || c.End-c.Start > 86400000 || c.End > time.Now().UnixMilli() {
		return invalid()
	}
	s, e := h.store.Readiness(ctx)
	if e != nil || s.Generation != c.Generation {
		return invalid()
	}
	rawView, e := h.readiness(ctx)
	if e != nil {
		return invalid()
	}
	v := rawView.(readinessView)
	p := diagnostic.Payload{Checks: []diagnostic.Check{}, Workers: []diagnostic.Check{}, Events: []diagnostic.Event{}, Gaps: []string{"current_accounting_only"}}
	gap := func(code string) {
		if !slices.Contains(p.Gaps, code) {
			p.Gaps = append(p.Gaps, code)
		}
	}
	aliases := map[string]int{}
	alias := func(tag, id string) int {
		if id == "" {
			return 0
		}
		k := tag + "/" + id
		if aliases[k] == 0 {
			aliases[k] = len(aliases) + 1
		}
		return aliases[k]
	}
	event := func(at time.Time, k string, op, host int, contextOnly bool) {
		if at.IsZero() || at.UnixMilli() < c.Start || at.UnixMilli() > c.End {
			gap("outside_window")
			return
		}
		if !diagnostic.EventKnown(k) {
			gap("unsupported_kind")
			return
		}
		if len(p.Events) >= 128 || op > 128 || host > 512 {
			gap("event_limit")
			return
		}
		p.Events = append(p.Events, diagnostic.Event{At: at.UnixMilli(), Kind: k, Operation: op, Host: host, Context: contextOnly})
	}
	host := ""
	keys := []string{}
	switch c.Selection {
	case "host", "window":
		if c.Incident != 0 {
			return invalid()
		}
		if c.Selection == "host" {
			host = c.Target
			if _, ok := s.Config.Hosts[host]; !ok || host == "" {
				return invalid()
			}
		} else if c.Target != "" {
			return invalid()
		}
		rows, limited, e := h.store.DiagnosticEvents(ctx)
		if e != nil {
			return invalid()
		}
		if limited {
			gap("history_not_retained")
		}
		for _, r := range rows {
			if r.At.UnixMilli() < c.Start || r.At.UnixMilli() > c.End {
				continue
			}
			if host != "" && r.Host != host {
				continue
			}
			if r.Kind == "" {
				gap("unsupported_kind")
				continue
			}
			event(r.At, r.Kind, alias("op", r.Key), alias("host", r.Host), r.Key == "")
		}
	case "incident":
		if h.incidents == nil || c.Incident == 0 || c.Target != "" {
			return invalid()
		}
		report := h.incidents.Report()
		found := false
		for _, r := range report.Rows {
			if r.ID == c.Incident {
				found = true
				if _, ok := s.Config.Hosts[r.Scope]; ok {
					host = r.Scope
				} else {
					gap("no_host_link")
				}
				if r.Unknown || report.Unavailable {
					gap("source_partial")
				}
				event(r.Opened, "opened", 1, alias("host", host), true)
				if r.Recovered != nil {
					event(*r.Recovered, "recovered", 1, alias("host", host), true)
				}
			}
		}
		if !found {
			return invalid()
		}
		gap("context_only")
	case "operation":
		if c.Incident != 0 || c.Target == "" {
			return invalid()
		}
		t, e := h.store.ReadOperationTrace(ctx, cihealth.JobKey{}, c.Target)
		if e != nil || t.Request == "" && t.Lane == "" {
			return invalid()
		}
		host = t.Host
		for _, k := range []string{t.Lane, t.Request, c.Target} {
			if k != "" {
				keys = append(keys, k)
			}
		}
		if t.Conflict {
			gap("context_only")
		}
		if t.Limited {
			gap("history_not_retained")
		}
		if t.Job.JobID == 0 {
			gap("no_link")
		}
		for _, r := range t.Points {
			if r.Context {
				event(r.At, r.Kind, 0, 0, true)
			} else {
				event(r.At, r.Kind, 1, alias("host", host), t.Conflict)
			}
		}
	default:
		return invalid()
	}
	for _, r := range s.Outstanding.Rows {
		if c.Selection == "incident" && host == "" {
			continue
		}
		if c.Selection == "operation" && !slices.Contains(keys, r.ID) && !slices.Contains(keys, r.Request) {
			continue
		}
		if host != "" && r.Host != host {
			continue
		}
		p.Current.CPU += r.Size.CPU
		p.Current.RAM += r.Size.RAM
		p.Current.Disk += r.Size.Disk
		p.Current.Slots += r.Size.Runners
		if c.Selection == "host" || c.Selection == "window" {
			key := r.Request
			if key == "" {
				key = r.ID
			}
			event(r.Since, "charged", alias("op", key), alias("host", r.Host), true)
		}
	}
	if len(p.Events) == 0 {
		gap("no_events")
	}
	slices.SortStableFunc(p.Events, func(a, b diagnostic.Event) int {
		if a.At == b.At {
			return 0
		}
		if a.At < b.At {
			return -1
		}
		return 1
	})
	names := map[string]string{"Writer": "writer", "Admission": "admission", "Installed acceptance": "acceptance", "Storage custody": "custody", "Qualification": "qualification", "Stock reader": "stock", "Recovery point": "recovery", "Recovery exercise": "recovery", "Server binding": "binding", "Boot identity": "boot", "Host inventory": "physical", "Rollout": "rollout", "Charged originals": "originals", "Runner intake": "intake"}
	for _, r := range v.Checks {
		id := 0
		if r.Group == "host" {
			if host != r.Scope && c.Selection != "window" {
				continue
			}
			id = alias("host", r.Scope)
		}
		if id > 512 || len(p.Checks) >= 512 {
			gap("check_limit")
			continue
		}
		name := names[r.Check]
		if r.Check == "Availability" {
			name = r.Scope
		}
		if strings.HasPrefix(r.Check, "Certificate ") {
			name = "certificate"
		}
		if !diagnostic.NameKnown(name) {
			gap("unsupported_kind")
			continue
		}
		reason := map[string]string{"ready": "current", "blocked": "hold", "unknown": "independent_review", "degraded": "incomplete", "stale": "expired", "unsupported": "unqualified", "disabled": "unavailable", "unavailable": "unavailable", "unconfigured": "unavailable"}[r.State]
		switch r.Reason {
		case "boot_changed", "no_fenced_handoff", "backup_review", "no_verified_copy", "outside_loss_goal", "inventory_expired", "trust_expired", "timing_partial", "timing_missing", "timing_unavailable", "inventory_sources_missing", "inventory_unknown", "inventory_hold", "trust_unverified", "report_missing", "role_attention", "publication_missing", "report_expired", "feature_off", "missing_observation", "binding_missing", "boot_witness_missing", "physical_unknown", "host_unhealthy", "no_commissioned_route", "reader_not_confirmed":
			reason = r.Reason
		}
		if r.State == "unavailable" || r.State == "unconfigured" {
			gap("reader_missing")
		}
		p.Checks = append(p.Checks, diagnostic.Check{Name: name, State: r.State, Reason: reason, Host: id, At: r.Observed.UnixMilli(), Until: r.Until.UnixMilli()})
	}
	w := h.workers.View(false)
	for _, r := range w.Rows {
		reason := "scheduled"
		if r.Failure != "" {
			reason = "previous_failure"
		}
		p.Workers = append(p.Workers, diagnostic.Check{Name: r.Name, State: r.State, Reason: reason, At: w.At.UnixMilli(), Until: w.Until.UnixMilli()})
	}
	until := v.Until
	if until.After(time.Now().Add(25 * time.Second)) {
		until = time.Now().Add(25 * time.Second)
	}
	m := diagnostic.Manifest{Version: 1, Role: "fleet_operator", Selection: c.Selection, Start: c.Start, End: c.End, Collected: time.Now().UnixMilli(), Until: until.UnixMilli(), Policy: s.Policy}
	bundle, b, e := diagnostic.Seal(m, p)
	if e != nil || !h.store.ForecastCurrent(ctx, s.Head) {
		return invalid()
	}
	summary := DiagnosticSummary{bundle.Manifest, bundle.Checksum, versionID(), len(b), len(p.Checks), len(p.Workers), len(p.Events), p.Gaps}
	h.diagnosticMu.Lock()
	defer h.diagnosticMu.Unlock()
	if len(h.previews) >= 4 {
		h.previews = h.previews[1:]
	}
	h.previews = append(h.previews, diagnosticPreview{summary, actor, c.Generation, s.Head, b})
	return summary, nil
}
func (h *Handler) ExportDiagnostic(ctx context.Context, actor string, c DiagnosticCommand) (string, error) {
	if c.Action != "export" || c.Target != "" || c.Incident != 0 || c.Selection != "" || c.Start != 0 || c.End != 0 {
		return "", diagnostic.Invalid
	}
	h.diagnosticMu.Lock()
	var found diagnosticPreview
	for i, p := range h.previews {
		if p.actor == actor && p.summary.Review == c.Review && c.Generation == p.generation {
			found = p
			h.previews = slices.Delete(h.previews, i, i+1)
			break
		}
	}
	h.diagnosticMu.Unlock()
	s := found.summary
	if time.Now().UnixMilli() >= s.Manifest.Until {
		return "", diagnostic.Invalid
	}
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(s.Manifest.Until))
	defer cancel()
	receipt := admission.DiagnosticReceipt{Manifest: s.Checksum, Bytes: s.Size, Selection: s.Manifest.Selection}
	if h.store.AuditDiagnostic(ctx, c.Generation, found.head, actor, c.Operation, receipt) != nil || ctx.Err() != nil {
		return "", diagnostic.Invalid
	}
	return string(found.raw), nil
}
