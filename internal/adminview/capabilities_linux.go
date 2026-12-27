package adminview

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"runtime/debug"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Only non-secret feature switches belong in discovery. A capability never
// grants authority and is never consulted to authorize a mutation.
type FleetFeatures struct {
	Trial                                                                             bool
	Prediction                                                                        bool
	Management, Team, Maintenance, Recovery, Documents, Sizing, Enrollment, Inventory bool
}
type Capability struct {
	ID         string    `json:"id"`
	State      string    `json:"state"`
	Reason     string    `json:"reason"`
	Owner      string    `json:"owner"`
	Action     string    `json:"action"`
	Requires   string    `json:"requires"`
	Configured bool      `json:"configured"`
	Observed   time.Time `json:"observed_at"`
	Until      time.Time `json:"valid_until"`
}
type Catalogue struct {
	Version       int          `json:"version"`
	Build         string       `json:"build"`
	Site          string       `json:"site"`
	Generation    uint64       `json:"generation"`
	Revision      string       `json:"revision"`
	Listener      string       `json:"listener"`
	Backend       string       `json:"backend"`
	Role          string       `json:"role"`
	Qualification string       `json:"qualification"`
	At            time.Time    `json:"observed_at"`
	Until         time.Time    `json:"valid_until"`
	Items         []Capability `json:"items"`
}

func (h *Handler) SetFleetFeatures(f FleetFeatures) { h.features = &f }

func catalogueHash(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func newCatalogue(site, role string, generation uint64, now time.Time) Catalogue {
	c := Catalogue{Version: 1, Build: "unversioned", Site: catalogueHash([]string{"capabilities/v1", site}), Generation: generation, Role: role, Listener: "fleet", Backend: "guarded-dir", Qualification: "unverified", At: now, Until: now.Add(30 * time.Second)}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			if s.Key == "vcs.revision" && len(s.Value) == 40 {
				c.Build = s.Value
			}
		}
	}
	return c
}
func (c *Catalogue) add(id, requires, owner, state, reason, action string, at, until time.Time) {
	if at.IsZero() {
		at = c.At
	}
	if until.IsZero() {
		until = c.Until
	}
	if until.After(c.At) && until.Before(c.Until) {
		c.Until = until
	}
	c.Items = append(c.Items, Capability{id, state, reason, owner, action, requires, state != "disabled" && state != "unconfigured" && state != "unsupported", at, until})
}
func (c *Catalogue) feature(id, requires string, enabled bool) {
	state, reason, action := "ready", "surface_enabled", "Open the feature for current evidence and permissions."
	if !enabled {
		state, reason, action = "disabled", "feature_off", "Ask the fleet operator to review configuration."
	}
	c.add(id, requires, "Fleet operator", state, reason, action, c.At, c.Until)
}
func (h *Handler) Capabilities(ctx context.Context, team *admission.TeamView, operator bool) (Catalogue, error) {
	if h.features == nil {
		return Catalogue{}, ErrConfiguration
	}
	act, auth, e := h.store.LookupTier1Activation(ctx)
	if e != nil || auth.Status != "active" {
		return Catalogue{}, ErrConfiguration
	}
	role := "fleet_reader"
	if operator {
		role = "fleet_operator"
	}
	if team != nil {
		role = team.Role
	}
	now := time.Now().UTC()
	c := newCatalogue(act.Spec.LineageID, role, auth.Generation, now)
	if operator || team != nil && (team.Role == "developer" || team.Role == "repository_admin") {
		available := false
		if h.reports != nil {
			for _, p := range h.reports.config.Schedules {
				if team == nil || p.Scope == team.Scope && p.Mode != "preview" {
					available = true
				}
			}
		}
		c.feature("summaries", "Scheduled period reports", available)
		c.feature("chargeback", "Operator price book", h.store.BillingEnabled(ctx))
		c.feature("workflow-detail", "Recorded workflow performance", h.ciHealth.Load() != nil)
	}
	c.feature("search", "Authorized fleet or scoped objects", true)
	if team != nil {
		if team.Generation != c.Generation || team.Expires <= now.Unix() {
			return Catalogue{}, ErrConfiguration
		}
		if expiry := time.Unix(team.Expires, 0); expiry.Before(c.Until) {
			c.Until = expiry
		}
		c.Revision = catalogueHash([]any{role, team.Revision, team.Scope, team.PolicyRevision, team.Expires})
		c.feature("team", "Current certificate grant", true)
		switch role {
		case "repository_admin":
			c.feature("capacity-request", "Repository grant", true)
			c.feature("workflow-preference", "Approved workflow", true)
		case "server_operator":
			c.feature("maintenance-request", "Server grant", true)
		}
		return c, nil
	}
	f := h.features
	c.feature("playback", "Trusted report checkpoints", h.reports != nil)
	c.feature("host-forecasts", "Periodic host pressure estimates", h.reports != nil)
	if h.backups == nil {
		c.feature("backups", "Private custody directory", false)
	} else {
		v := h.backups.Status(ctx, now)
		state, reason, action := "unavailable", "no_verified_copy", "Check backup worker and custody."
		var at, until time.Time
		if v.Last != nil {
			at = v.Last.Manifest.Verified
			until = v.Last.Manifest.Start.Add(time.Duration(v.LossGoal) * time.Second)
			state, reason, action = "ready", "verified_snapshot", "Review newer operations and independent custody."
			if !now.Before(until) {
				state, reason = "stale", "outside_loss_goal"
			} else if v.Warning != "" || v.Last.Manifest.Ledger.Generation != c.Generation {
				state, reason = "degraded", "backup_review"
			}
		}
		c.add("backups", "Verified disabled copy", "Recovery custodian", state, reason, action, at, until)
	}
	c.feature("readiness", "Fleet evidence", h.readerEvidence != nil)
	c.feature("database-health", "Database sampler", h.workers != nil)
	c.feature("workers", "Fleet supervision", h.workers != nil)
	if operator {
		c.feature("diagnostics", "Redacted local review", h.readerEvidence != nil)
		c.feature("delivery-control", "Private outbox", h.delivery != nil)
		c.feature("worker-control", "Approved background tasks", h.workers != nil)
	}
	c.feature("outstanding", "Ledger access", true)
	c.feature("timeline", "Ledger access", true)
	c.feature("observation-review", "Archive", h.observations != nil)
	c.feature("simulation", "Detached inputs only", true)
	c.add("zfs", "Independent backend evidence", "Qualification owner", "unsupported", "backend_unqualified", "Keep the ZFS path disabled.", now, c.Until)
	var policy string
	snap, err := h.store.Snapshot(ctx)
	if err == nil {
		policy = fmt.Sprint(admission.PolicyRevision(snap.Config))
	}
	if !f.Inventory {
		c.add("inventory", "Bounded stock and physical readers", "Host custodian", "unconfigured", "inventory_sources_missing", "Commission independent readers.", now, c.Until)
	} else if err != nil || len(snap.Config.Hosts) == 0 {
		c.add("inventory", "Complete inventory", "Host custodian", "unavailable", "inventory_unknown", "Inspect reader status.", now, c.Until)
	} else {
		earliest := now
		healthy := true
		for _, host := range snap.Config.Hosts {
			if host.ObservedAt.Before(earliest) {
				earliest = host.ObservedAt
			}
			healthy = healthy && host.Healthy && !host.ObservedAt.After(now)
		}
		until := earliest.Add(snap.Config.MaxObservationAge)
		state, reason, action := "ready", "inventory_current", "Review individual scope eligibility."
		switch {
		case earliest.IsZero():
			state, reason, action = "unavailable", "missing_observation", "Obtain a complete inventory."
		case !now.Before(until):
			state, reason, action = "stale", "inventory_expired", "Request fresh reconciliation."
		case !snap.Ready || !healthy || snap.GuardedInventoryHold != "":
			state, reason, action = "blocked", "inventory_hold", "Inspect the reconciliation hold."
		}
		c.add("inventory", "Fresh healthy hosts and writer barrier", "Host custodian", state, reason, action, earliest, until)
	}
	if h.certificates == nil {
		c.add("trust", "Signed role report", "Trust custodian", "unconfigured", "report_missing", "Configure an independent report verifier.", now, c.Until)
	} else {
		v := h.certificates.Read(now)
		state, reason, action := "ready", "coverage_current", "Inspect role coverage."
		if v.Provenance != "verified" || v.Freshness != "fresh" {
			state, reason, action = "unavailable", "trust_unverified", "Verify provenance and report freshness."
			if v.Freshness == "stale" {
				state, reason = "stale", "trust_expired"
			}
		} else {
			for _, r := range v.Entries {
				if r.Status != "current" || r.Link != "verified" || len(r.AffectedBy) != 0 {
					state, reason, action = "degraded", "role_attention", "Review missing, invalid or expiring roles."
				}
				if r.Until.After(now) && r.Until.Before(v.Deadline) {
					v.Deadline = r.Until
				}
			}
		}
		c.add("trust", "Signed role report", "Trust custodian", state, reason, action, v.Observed, v.Deadline)
	}
	feed, ok := h.reportTiming(now)
	state, reason, action := "unconfigured", "timing_missing", "Configure an approved job reader."
	if h.ciHealth.Load() != nil {
		state, reason, action = "unavailable", "timing_unavailable", "Check the job reader and its observation lease."
		if ok {
			state, reason, action = "ready", "timing_observed", "Inspect observed jobs."
			if feed.Coverage == "bounded_partial" {
				state, reason, action = "degraded", "timing_partial", "Inspect incomplete coverage."
			}
		}
	}
	deadline := c.Until
	if ok {
		deadline = feed.At.Add(ciDisplayLifetime)
	}
	c.add("jobs", "Approved job source", "Job observer", state, reason, action, feed.At, deadline)
	v := h.reportingView(now)
	if !v.Enabled {
		c.feature("reports", "Scheduled publisher", false)
	} else {
		state, reason, action = "ready", "report_current", "Read the latest publication."
		expiry := c.Until
		if !v.Fresh {
			state, reason, action = "stale", "report_expired", "Check last publication and lag."
		}
		if v.Error != "" || len(v.History) == 0 {
			state, reason, action = "unavailable", "publication_missing", "Inspect worker health."
		} else {
			expiry = v.History[len(v.History)-1].Ledger.At.Add(time.Duration(v.Interval+h.reports.config.Timeout) * time.Second)
		}
		c.add("reports", "Recent successful publication", "Fleet operator", state, reason, action, v.Attempt, expiry)
	}
	if !v.Enabled {
		c.feature("metrics", "Worker telemetry", h.workers != nil)
	} else {
		c.add("metrics", "Fresh report", "Fleet operator", state, reason, action, v.Attempt, c.Until)
	}
	c.feature("incidents", "Local incident monitor", h.incidents != nil)
	if operator {
		c.feature("team", "Delegated access configuration", f.Team)
		c.feature("maintenance", "Physical and stock readers", f.Maintenance)
		c.feature("recovery-plan", "Management authority", true)
		c.feature("recovery", "Original-owner verification", f.Recovery)
		c.feature("retention", "History inventory and reviewed batches", true)
		c.feature("upgrade", "Version inventory and staged upgrade review", true)
		c.feature("bulk", "Batch repository preferences", f.Documents)
		c.feature("budget-settings", "Review slot prices and budget limits", f.Documents)
		c.feature("sharing", "Reviewed scheduling shares", f.Documents)
		c.feature("recommendations", "Policy worklist", f.Documents)
		c.feature("policy-trial", "Supervised policy trial", f.Trial)
		c.feature("prediction", "Preparation window", f.Prediction)
		c.feature("fleet-document", "Reviewed policy documents", f.Documents)
		c.feature("sizing", "Approved pool pair and evidence", f.Sizing)
		c.feature("enrollment", "Commissioning templates", f.Enrollment)
		c.feature("fleet-policy", "Management authority", f.Management)
		if auth.GrantsPaused {
			c.add("grants", "Active authority", "Fleet operator", "blocked", "grants_paused", "Inspect the pause and its original authorisation.", now, c.Until)
		} else {
			c.feature("grants", "Individual admission required", true)
		}
	}
	if !v.Enabled {
		for _, id := range []string{"investment", "forecasts", "queue-targets"} {
			c.feature(id, "Reporting enabled", false)
		}
	} else {
		if h.reports.config.Planning != nil && (v.PlanningError != "" || len(v.Planning) == 0 || !v.Fresh) {
			c.add("investment", "Planning model", "Fleet operator", "unavailable", "planning_unknown", "Review planning coverage.", v.Attempt, c.Until)
		} else {
			c.feature("investment", "Planning model", h.reports.config.Planning != nil)
		}
		forecasts, _ := h.readForecasts(ctx)
		targets, _ := h.readTargets(ctx)
		for _, id := range []string{"forecasts", "queue-targets"} {
			status := forecasts.(forecastView).Status
			if id == "queue-targets" {
				status = targets.(targetView).Status
			}
			if status == "no active targets" {
				c.feature(id, "Active targets", false)
			} else if status == "stale inputs" {
				c.add(id, "Current reports and observed demand", "Job observer", "stale", "input_changed", "Await a fresh report.", v.Attempt, c.Until)
			} else if status != "observed" || !ok || !v.Fresh || v.Error != "" {
				c.add(id, "Current reports and observed demand", "Job observer", "unavailable", "evidence_missing", "Check job coverage and last publication.", now, c.Until)
			} else {
				c.feature(id, "Current reports and observed demand", true)
			}
		}
	}
	signature := []any{c.Site, c.Generation, c.Role, c.Build, policy}
	for _, item := range c.Items {
		signature = append(signature, item.ID, item.Reason)
	}
	c.Revision = catalogueHash(signature)
	if !time.Now().Before(c.Until) {
		return Catalogue{}, ErrConfiguration
	}
	return c, nil
}
