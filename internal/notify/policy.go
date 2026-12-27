// Package notify implements deterministic routing without transport access.
package notify

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"time"
	_ "time/tzdata"
)

type Rule struct {
	Scope    string   `json:"scope"`
	Owner    string   `json:"owner"`
	Severity string   `json:"severity"`
	Kind     string   `json:"kind"`
	Zone     string   `json:"zone"`
	Days     []int    `json:"days"`
	Quiet    []int    `json:"quiet_minutes"`
	Override bool     `json:"critical_override"`
	Digest   int      `json:"digest_minutes"`
	Deadline int      `json:"ack_minutes"`
	Tiers    []string `json:"tiers"`
}
type Policy struct {
	Owners map[string]string `json:"owners"`
	Rules  []Rule            `json:"rules"`
}

var valid = regexp.MustCompile("^[a-z][a-z0-9_-]{0,47}$")

func Identifier(s string) bool { return valid.MatchString(s) }
func (p Policy) Valid() bool {
	if len(p.Owners) > 512 || len(p.Rules) > 64 {
		return false
	}
	for s, o := range p.Owners {
		if len(s) == 0 || len(s) > 256 || !Identifier(o) {
			return false
		}
	}
	for _, r := range p.Rules {
		if len(r.Scope) > 256 || len(r.Kind) > 256 || r.Owner != "" && !Identifier(r.Owner) || r.Severity != "" && r.Severity != "critical" && r.Severity != "warning" || len(r.Tiers) == 0 || len(r.Tiers) > 6 || r.Digest < 1 || r.Digest > 1440 || r.Deadline < 1 || r.Deadline > 1440 {
			return false
		}
		if r.Zone == "" || r.Zone == "Local" || len(r.Zone) > 64 {
			return false
		}
		if _, err := time.LoadLocation(r.Zone); err != nil {
			return false
		}
		if len(r.Days) > 7 {
			return false
		}
		for _, d := range r.Days {
			if d < 0 || d > 6 {
				return false
			}
		}
		if len(r.Quiet) > 0 {
			if len(r.Quiet) != 2 || r.Quiet[0] == r.Quiet[1] {
				return false
			}
			for _, q := range r.Quiet {
				if q < 0 || q >= 1440 {
					return false
				}
			}
		}
		for _, target := range r.Tiers {
			if !Identifier(target) || target == "console" {
				return false
			}
		}
	}
	return true
}
func Hash(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }

type Event struct {
	ID        uint64    `json:"id"`
	Scope     string    `json:"scope"`
	Kind      string    `json:"kind"`
	Severity  string    `json:"severity"`
	Opened    time.Time `json:"opened"`
	At        time.Time `json:"at"`
	Assigned  string    `json:"assigned,omitempty"`
	Unknown   bool      `json:"unknown,omitempty"`
	Muted     time.Time `json:"muted_until,omitzero"`
	Ack       time.Time `json:"acknowledged_at,omitzero"`
	Recovered bool      `json:"recovered,omitempty"`
}
type Decision struct {
	Policy     string    `json:"policy"`
	Owner      string    `json:"owner"`
	Recipient  string    `json:"recipient"`
	Tier       int       `json:"tier"`
	Reason     string    `json:"reason"`
	Next       time.Time `json:"next,omitzero"`
	Escalate   time.Time `json:"escalate,omitzero"`
	Key        string    `json:"key,omitempty"`
	Issued     time.Time `json:"issued,omitzero"`
	Transition string    `json:"transition,omitempty"`
	Rule       int       `json:"rule"`
}

func (r Rule) quiet(at time.Time) bool {
	z, err := time.LoadLocation(r.Zone)
	if err != nil {
		return true
	}
	local := at.In(z)
	allowed := len(r.Days) == 0
	for _, day := range r.Days {
		if day == int(local.Weekday()) {
			allowed = true
		}
	}
	if !allowed || len(r.Quiet) == 0 {
		return !allowed
	}
	x, a, b := 60*local.Hour()+local.Minute(), r.Quiet[0], r.Quiet[1]
	if a < b {
		return x >= a && x < b
	}
	return x >= a || x < b
}
func (p Policy) Decide(site, revision string, e Event, old Decision) Decision {
	owner := e.Assigned
	if owner == "" {
		owner = p.Owners[e.Scope]
	}
	if owner == "" {
		owner = "operators"
	}
	d := Decision{Policy: revision, Owner: owner, Recipient: "console", Reason: "local"}
	if e.Recovered {
		d.Reason = "recovered"
		return d
	}
	for i, r := range p.Rules {
		if r.Scope != "" && r.Scope != e.Scope || r.Owner != "" && r.Owner != owner || r.Kind != "" && r.Kind != e.Kind || r.Severity != "" && r.Severity != e.Severity {
			continue
		}
		d.Rule = i + 1
		deadline := time.Duration(r.Deadline) * time.Minute
		age := e.At.Sub(e.Opened)
		if !e.Ack.IsZero() {
			age = e.Ack.Sub(e.Opened)
		}
		d.Tier = min(len(r.Tiers)-1, max(0, int(age/deadline)))
		d.Recipient = r.Tiers[d.Tier]
		if d.Tier+1 < len(r.Tiers) {
			d.Escalate = e.Opened.Add(time.Duration(d.Tier+1) * deadline)
		}
		switch {
		case !e.Ack.IsZero():
			d.Reason = "acknowledged"
			d.Escalate = time.Time{}
			return d
		case e.Unknown:
			d.Reason = "evidence_missing"
			return d
		case e.Muted.After(e.At):
			d.Reason = "muted"
			d.Next = e.Muted
			return d
		}
		quiet := r.quiet(e.At)
		if quiet && !(r.Override && e.Severity == "critical") {
			d.Reason = "off_schedule"
			// Re-evaluate on the next local minute boundary, including DST changes.
			d.Next = e.At.Truncate(time.Minute).Add(time.Minute)
			return d
		}
		interval := time.Duration(r.Digest) * time.Minute
		same := old.Policy == revision && old.Rule == d.Rule && old.Owner == owner && old.Tier == d.Tier && old.Recipient == d.Recipient && old.Key != ""
		if same && e.At.Before(old.Issued.Add(interval)) {
			old.Reason = "duplicate"
			return old
		}
		d.Reason = "opening"
		if same {
			d.Reason = "digest"
		} else if d.Tier > 0 {
			d.Reason = "escalation"
		} else if old.Policy != "" {
			d.Reason = "resumed"
		}
		if quiet {
			d.Reason = "critical_override"
		}
		d.Transition = d.Reason
		d.Key = Hash([]any{site, e.ID, e.Opened, revision, d.Owner, d.Recipient, d.Tier, e.At, d.Transition})
		d.Issued = e.At
		d.Next = e.At.Add(interval)
		if !d.Escalate.IsZero() && d.Escalate.Before(d.Next) {
			d.Next = d.Escalate
		}
		return d
	}
	return d
}
