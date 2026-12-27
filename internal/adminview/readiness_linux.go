package adminview

import (
	"context"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"slices"
	"strings"
	"time"
)

type readinessCheck struct {
	Key      string    `json:"key"`
	Group    string    `json:"group"`
	Scope    string    `json:"scope"`
	Check    string    `json:"check"`
	State    string    `json:"state"`
	Reason   string    `json:"reason"`
	Required []string  `json:"required"`
	Optional []string  `json:"optional"`
	Owner    string    `json:"owner"`
	Next     string    `json:"next"`
	Anchor   string    `json:"anchor"`
	Observed time.Time `json:"observed_at"`
	Until    time.Time `json:"valid_until"`
	Proof    string    `json:"proof"`
}
type readinessView struct {
	Version    int              `json:"version"`
	Site       string           `json:"site"`
	Session    string           `json:"session"`
	Generation uint64           `json:"generation"`
	Build      string           `json:"build"`
	Revision   string           `json:"revision"`
	At         time.Time        `json:"observed_at"`
	Until      time.Time        `json:"valid_until"`
	Checks     []readinessCheck `json:"checks"`
	Blockers   map[string]int   `json:"blockers"`
}

func (h *Handler) SetReaderEvidence(f func() admission.ReaderEvidence) {
	h.readerEvidence = f
	h.reviewScope = versionID()
}

func (h *Handler) readiness(ctx context.Context) (any, error) {
	c, e := h.Capabilities(ctx, nil, false)
	if e != nil || h.readerEvidence == nil {
		return nil, ErrConfiguration
	}
	s, e := h.store.Readiness(ctx)
	if e != nil || s.Generation != c.Generation {
		return nil, ErrConfiguration
	}
	now := s.At.UTC()
	v := readinessView{Version: 1, Site: c.Site, Session: h.reviewScope, Generation: c.Generation, Build: c.Build, At: now, Until: c.Until, Blockers: map[string]int{"inspect": 0, "admit": 0, "drain": 0, "recover": 0, "deploy": 0}}
	reader := h.readerEvidence()
	same := s.Epoch == reader.Epoch && reader.Epoch > 0
	if !same {
		reader = admission.ReaderEvidence{}
	}
	stages := map[string]string{}
	if h.writerRollout != nil {
		stages = h.writerRollout(ctx)
	}
	v.Revision = catalogueHash([]any{v.Session, c.Site, c.Generation, c.Build, admission.PolicyRevision(s.Config), s.Policy, s.Bindings, s.Expected, stages})
	add := func(group, scope, check, required, optional, state, reason, owner, next, anchor string, at, until time.Time, identity any) {
		if at.IsZero() {
			at = now
		}
		if until.IsZero() {
			until = c.Until
		}
		if state == "ready" && (at.After(now) || !now.Before(until)) {
			state, reason = "stale", "observation_expired"
		}
		if until.After(now) && until.Before(v.Until) {
			v.Until = until
		}
		key := catalogueHash([]string{c.Site, group, scope, check})
		row := readinessCheck{key, group, scope, check, state, reason, strings.Fields(required), strings.Fields(optional), owner, next, anchor, at, until, catalogueHash([]any{v.Revision, key, state, reason, identity})}
		v.Checks = append(v.Checks, row)
		for _, mode := range row.Required {
			if state != "ready" {
				v.Blockers[mode]++
			}
		}
	}
	const operational = "admit drain recover deploy"
	const all = "inspect " + operational
	const place = "admit deploy"
	zero := time.Time{}
	add("site", "Fleet", "Writer", all, "", "ready", fmt.Sprintf("generation_%d", c.Generation), "Writer operator", "Review current authority.", "capabilities", now, c.Until, c.Generation)
	state, reason := "ready", "ledger_current"
	if !s.Ready || s.Hold != "" || s.Paused || len(s.Config.Hosts) == 0 || s.Outstanding.UnmatchedLanes != 0 {
		state, reason = "blocked", "writer_hold"
	}
	if s.Hold != "" {
		reason = s.Hold
	}
	add("site", "Fleet", "Admission", place, "inspect", state, reason, "Writer operator", "Resolve holds and review unmatched charges.", "outstanding", now, c.Until, []any{s.Paused, s.Outstanding.UnmatchedLanes})
	add("site", "Fleet", "Installed acceptance", "deploy", "inspect", "unknown", "independent_approval_required", "Release owner", "Confirm independent installed evidence under #904 and #948 before #53.", "commissioning", now, c.Until, nil)
	add("backend", "DIR", "Storage custody", operational, "inspect", "unknown", "independent_custody_required", "Storage custodian", "Verify quota, retention and original storage receipts under #1031.", "outstanding", now, c.Until, nil)
	add("backend", "ZFS", "Qualification", "", "", "unsupported", "outside_active_backend", "Backend owner", "Keep this backend disabled.", "capabilities", now, c.Until, nil)
	for _, item := range c.Items {
		required, optional, anchor := "", "inspect", "capabilities"
		switch item.ID {
		case "jobs":
			required, anchor = place, "jobs"
		case "inventory":
			required, anchor = operational, "hosts"
		case "trust":
			required, anchor = operational, "trust"
		case "reports":
			anchor = "reports"
		case "backups":
			required, anchor = "recover deploy", "backups"
		default:
			continue
		}
		add("service", item.ID, "Availability", required, optional, item.State, item.Reason, item.Owner, item.Action, anchor, item.Observed, item.Until, item.Observed)
	}
	if h.certificates != nil {
		t := h.certificates.Read(now)
		for _, entry := range t.Entries {
			state := "unknown"
			if entry.Status == "current" && entry.Link == "verified" && len(entry.AffectedBy) == 0 && t.Provenance == "verified" && t.Freshness == "fresh" {
				state = "ready"
			}
			add("service", entry.Role.Service, "Certificate "+entry.Role.Name, operational, "inspect", state, entry.Status+" · issuer "+entry.Role.Issuer+" "+entry.Link, "Trust custodian", "Verify certificate chain and affected roles.", "trust", t.Observed, t.Deadline, entry)
		}
	}
	age := min(s.Config.MaxObservationAge, time.Minute)
	state, reason = "unknown", "reader_not_confirmed"
	if same && reader.Complete && !reader.At.IsZero() {
		state, reason = "ready", "completed_barrier"
	}
	end := zero
	if !reader.At.IsZero() {
		end = reader.At.Add(age)
	}
	add("service", "Stock", "Stock reader", operational, "inspect", state, reason, "Stock operator", "Check the latest complete stock and host inventory.", "commissioning", reader.At, end, s.Epoch)
	backup := h.backups.Status(ctx, now)
	state, reason = "unknown", "backup_unknown"
	if p := backup.Last; p != nil {
		state, reason = "ready", fmt.Sprintf("age %d s · potential loss %d s", backup.Age, backup.Exposed)
		if backup.Warning != "" || backup.Drift == nil || backup.Exposed > int64(backup.LossGoal) || p.Manifest.Ledger.Generation != s.Generation {
			state = "blocked"
		}
	}
	add("site", "Fleet", "Recovery point", "recover deploy", "inspect", state, reason, "Recovery custodian", "Compare newer operations and restore a disabled copy offline.", "backups", now, c.Until, backup.Last)
	add("site", "Fleet", "Recovery exercise", "recover deploy", "inspect", "unknown", "external_review_required", "Independent reviewer", "Review disabled comparison, missing custody and measured recovery under #1023.", "backups", now, c.Until, nil)
	ids := make([]string, 0, len(s.Config.Hosts))
	for id := range s.Config.Hosts {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	if len(ids) == 0 {
		add("site", "Fleet", "Enrollment", operational, "inspect", "unknown", "empty_setup", "Fleet operator", "Complete host registration and verify the first pair.", "commissioning", now, c.Until, nil)
	}
	for _, id := range ids {
		host, b := s.Config.Hosts[id], s.Bindings[id]
		state, reason = "unknown", "binding_missing"
		if b.Sequence > 0 && b.ServerVersion != "" {
			state, reason = "ready", "bound_version"
		}
		add("host", id, "Server binding", operational, "inspect", state, reason, "Host custodian", "Compare the monitoring binding and component version.", "hosts", b.ObservedAt, c.Until, b)
		at := reader.Times[id]
		end = zero
		if !at.IsZero() {
			end = at.Add(age)
		}
		state, reason = "unknown", "boot_witness_missing"
		if reader.Boots[id] != "" && s.Expected[id] != "" {
			if reader.Boots[id] != s.Expected[id] {
				state, reason = "blocked", "boot_changed"
			} else if reader.Complete {
				state, reason = "ready", "boot_matches"
			}
		}
		add("host", id, "Boot identity", operational, "inspect", state, reason, "Host custodian", "Keep changed boots fenced and review #1033.", "commissioning", at, end, reader.Boots[id])
		state, reason = "unknown", "physical_unknown"
		if !host.ObservedAt.IsZero() {
			state, reason = "blocked", "host_unhealthy"
			if host.Healthy && reader.Complete {
				state, reason = "ready", "healthy"
			}
		}
		add("host", id, "Host inventory", operational, "inspect", state, reason, "Host observer", "Refresh bounded physical observations.", "hosts", host.ObservedAt, host.ObservedAt.Add(age), s.Epoch)
		state, reason = "unknown", "no_commissioned_route"
		routes := []string{}
		for _, r := range s.Scopes {
			if r.Host == id {
				routes = append(routes, r.Review)
				if r.Status != "placements_enabled" || stages[id] != "full_policy" {
					state, reason = "blocked", r.Status
				} else if state == "unknown" {
					state, reason = "ready", "policy_enabled"
				}
			}
		}
		add("host", id, "Rollout", place, "inspect", state, reason+" · "+stages[id], "Fleet operator", "Check first birth, successor and full policy separately.", "commissioned-pools", now, c.Until, routes)
		count, unknown := 0, 0
		originals := []string{}
		for _, r := range s.Outstanding.Rows {
			if r.Host == id && r.Condition != "accounted" {
				count++
				originals = append(originals, r.ID)
				if r.Condition == "conflict" || r.Condition == "missing" || r.Condition == "ownership" {
					unknown++
				}
			}
		}
		slices.Sort(originals)
		state = "ready"
		if count > 0 || s.Outstanding.UnmatchedLanes > 0 {
			state = "blocked"
		}
		add("host", id, "Charged originals", "drain recover deploy", "inspect admit", state, fmt.Sprintf("%d charged · %d uncertain", count, unknown), "Runner operator", "Trace each original and retain uncertain work.", "outstanding", now, c.Until, originals)
		m := s.Maintenance
		state, reason = "unknown", "no_fenced_handoff"
		if slices.Contains(m.Hosts, id) && m.Generation == s.Generation && m.Epoch == s.Epoch && reader.Complete && m.Blocker == "" && m.Stock == 0 && m.Native == 0 && m.Charges == 0 && (m.State == "verified" || m.State == "maintenance" || m.State == "revalidated") {
			state, reason = "ready", m.State
		}
		add("host", id, "Runner intake", "drain recover deploy", "inspect", state, reason, "Stock operator", "Check registration removal and late assignments. Idle runners can accept work after pause. See #1047.", "outstanding", m.At, end, m.Operation)
	}
	if !time.Now().Before(v.Until) || !h.store.ForecastCurrent(ctx, s.Head) {
		return nil, ErrConfiguration
	}
	return v, nil
}
