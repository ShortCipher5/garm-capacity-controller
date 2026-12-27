// Package diagnostic defines the complete public vocabulary. No source
// record, payload, label, free text, or extensible map crosses this boundary.
package diagnostic

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
)

const Limit = 256 << 10

var Invalid = errors.New("invalid or unsupported diagnostic bundle")

type Manifest struct {
	Version   int    `json:"version"`
	Role      string `json:"role"`
	Selection string `json:"selection"`
	Start     int64  `json:"from_ms"`
	End       int64  `json:"through_ms"`
	Collected int64  `json:"collected_ms"`
	Until     int64  `json:"preview_until_ms"`
	Policy    int64  `json:"policy_revision"`
	Bytes     int    `json:"payload_bytes"`
	Digest    string `json:"payload_sha256"`
}
type Event struct {
	At        int64  `json:"at_ms"`
	Kind      string `json:"kind"`
	Operation int    `json:"operation_alias,omitempty"`
	Host      int    `json:"host_alias,omitempty"`
	Context   bool   `json:"context_only"`
}
type Check struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Reason string `json:"reason"`
	Host   int    `json:"host_alias,omitempty"`
	At     int64  `json:"observed_ms"`
	Until  int64  `json:"until_ms"`
}
type Accounting struct {
	Slots int64 `json:"slots"`
	CPU   int64 `json:"cpu_millis"`
	RAM   int64 `json:"ram_mib"`
	Disk  int64 `json:"disk_mib"`
}
type Payload struct {
	Checks  []Check    `json:"checks"`
	Events  []Event    `json:"events"`
	Workers []Check    `json:"workers"`
	Current Accounting `json:"current_charges"`
	Gaps    []string   `json:"omissions"`
}
type Bundle struct {
	Manifest Manifest `json:"manifest"`
	Payload  Payload  `json:"payload"`
	Checksum string   `json:"manifest_sha256"`
}

func hash(b []byte) string    { return fmt.Sprintf("%x", sha256.Sum256(b)) }
func one(list, s string) bool { return slices.Contains(strings.Fields(list), s) }
func EventKnown(k string) bool {
	return one("opened recovered reserved grant_issued placement create_authorized created_observed start_authorized started_observed registration_observed assignment_observed execution_started completed delete_authorized delete_observed process_retired released advisory_broker_policy_replaced admin_policy_change reconciliation_started reconciliation_completed reconciliation_incarnation_conflict charged failed unknown deleting idle running preparing withdrawing prepared", k)
}
func NameKnown(k string) bool {
	return one("jobs inventory trust reports backups writer admission acceptance custody qualification stock recovery binding boot physical rollout originals intake certificate", k)
}
func (valid Check) ok(worker bool) bool {
	if valid.Host < 0 || valid.Host > 512 {
		return false
	}
	if worker {
		return one("reports incidents sizing host-archive recovery backups requests database delivery prediction policy-trial", valid.Name) && one("disabled stopped paused running stuck overdue failed idle", valid.State) && one("scheduled previous_failure", valid.Reason)
	}
	return NameKnown(valid.Name) && one("ready blocked unsupported stale unknown degraded disabled unconfigured unavailable", valid.State) && one("current incomplete unavailable unqualified independent_review hold expired boot_changed no_fenced_handoff backup_review no_verified_copy outside_loss_goal inventory_expired trust_expired timing_partial timing_missing timing_unavailable inventory_sources_missing inventory_unknown inventory_hold trust_unverified report_missing role_attention publication_missing report_expired feature_off missing_observation binding_missing boot_witness_missing physical_unknown host_unhealthy no_commissioned_route reader_not_confirmed", valid.Reason)
}
func Seal(m Manifest, p Payload) (Bundle, []byte, error) {
	var out Bundle
	if m.Version != 1 || m.Role != "fleet_operator" || !one("operation host incident window", m.Selection) || m.Start < 1 || m.End < m.Start || m.End-m.Start > 86400000 || m.Collected < m.End || m.Until <= m.Collected || m.Until-m.Collected > 30000 || m.Policy < 0 || len(p.Events) > 128 || len(p.Checks) > 512 || len(p.Workers) > 32 || len(p.Gaps) > 16 || p.Current.Slots < 0 || p.Current.CPU < 0 || p.Current.RAM < 0 || p.Current.Disk < 0 {
		return out, nil, Invalid
	}
	prev := m.Start
	for _, e := range p.Events {
		if e.At < prev || e.At > m.End || e.Host < 0 || e.Host > 512 || e.Operation < 0 || e.Operation > 128 || !EventKnown(e.Kind) {
			return out, nil, Invalid
		}
		prev = e.At
	}
	for _, r := range p.Checks {
		if !r.ok(false) {
			return out, nil, Invalid
		}
	}
	for _, r := range p.Workers {
		if !r.ok(true) {
			return out, nil, Invalid
		}
	}
	for _, g := range p.Gaps {
		if !one("reader_missing event_limit check_limit unsupported_kind context_only source_partial no_link outside_window no_events history_not_retained current_accounting_only no_host_link", g) {
			return out, nil, Invalid
		}
	}
	raw, _ := json.Marshal(p)
	m.Bytes, m.Digest = len(raw), hash(raw)
	header, _ := json.Marshal(m)
	out = Bundle{m, p, hash(header)}
	b, e := json.Marshal(out)
	if e != nil || len(b) > Limit {
		return Bundle{}, nil, Invalid
	}
	return out, b, nil
}
func Verify(raw []byte) (Bundle, error) {
	var v Bundle
	if len(raw) > Limit || json.Unmarshal(raw, &v) != nil {
		return v, Invalid
	}
	// Match exact canonical output to reject unknown, duplicate, omitted and
	// incorrectly cased fields as well as both kinds of checksum mismatch.
	verified, canonical, err := Seal(v.Manifest, v.Payload)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return Bundle{}, Invalid
	}
	return verified, nil
}
