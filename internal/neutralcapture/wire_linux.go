//go:build linux

package neutralcapture

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture/contract"
)

// This is an unregistered boundary contract, not a transport, ledger write,
// evidence publisher, or native authorization route.
const (
	Version      = "native-neutral-capture/v2"
	MaxBodyBytes = 64 << 10
	maxPoints    = contract.MaxAllocationWindowPoints
	maxGap       = cihealth.MaxJobResourceGap
	// These wire receipt windows must not exceed the owner-side retention windows.
	captureLifetime = 2 * time.Hour
	sealLifetime    = 2 * time.Minute
)

var errUnavailable = errors.New("neutral capture handoff unavailable")

type Scope struct {
	PermitID              string `json:"permit_id"`
	ParentClaimID         string `json:"parent_claim_id"`
	EnvelopeDigest        string `json:"envelope_digest"`
	DomainID              string `json:"domain_id"`
	PolicyDigest          string `json:"policy_digest"`
	ReconciliationEpoch   int64  `json:"reconciliation_epoch"`
	DomainBindingSequence int64  `json:"domain_binding_sequence"`
	ResourceID            string `json:"resource_id"`
	BootID                string `json:"boot_id"`
	InitStartTicks        uint64 `json:"init_start_ticks"`
	ManifestDigest        string `json:"manifest_digest"`
	StockSourceIdentity   string `json:"stock_source_identity"`
	StockPoolID           string `json:"stock_pool_id"`
	StockInstanceID       string `json:"stock_instance_id"`
	RunnerAgentID         int64  `json:"runner_agent_id"`
	StopClaimID           string `json:"stop_claim_id"`
	StopIntentDigest      string `json:"stop_intent_digest"`
	StopOperationID       string `json:"stop_operation_id"`
}

type Point struct {
	// From the held cgroup descriptor, not a lookup by mutable guest name.
	Device uint64  `json:"cgroup_device"`
	Inode  uint64  `json:"cgroup_inode"`
	Before string  `json:"before"`
	After  string  `json:"after"`
	CPU    *uint64 `json:"cpu_ns"`
	RAM    *uint64 `json:"ram_bytes"`
}

type Request struct {
	Version   string  `json:"version"`
	Scope     Scope   `json:"scope"`
	StartedAt string  `json:"started_at"`
	SealedAt  string  `json:"sealed_at"`
	Points    []Point `json:"points"`
}

// The future ledger must construct this from its own current, transactionally
// verified receipts, originally accepted boot witness, and the identity of
// the original held workload cgroup accepted after guarded START of the original
// CREATE resource. It must never derive any member from the submitted request.
// The producer must sample through that held descriptor and omit a point if
// its identity cannot be verified around the read. A verified leaf or a
// successful STOP alone does not establish the original guest or cgroup.
type Expectation struct {
	Scope           Scope
	OwnerLeaf       string
	CgroupDevice    uint64
	CgroupInode     uint64
	LaunchNotBefore time.Time
	StopClaimedAt   time.Time
	StopSettledAt   time.Time
}

// Validate checks canonical v2 receipt bytes against independently supplied
// custody facts and the exact enrolled owner leaf. state must come from the
// live receiving connection after verifying the client certificate for the
// owner role; a manually assembled state is never evidence of authentication.
// A valid receipt is not a job assignment, publication right, or durable
// acknowledgement. Do not expose this boundary until one ledger transaction
// both rebuilds the independent expectation and consumes the sole permit
// slot. A cache entry or request digest is not the replay key.
func Validate(raw []byte, state *tls.ConnectionState, want Expectation, now time.Time) (Request, error) {
	var r Request
	fail := func() (Request, error) { return Request{}, errUnavailable }
	if len(raw) == 0 || len(raw) > MaxBodyBytes || !hash(want.OwnerLeaf) || !peer(state, want.OwnerLeaf) ||
		!validScope(want.Scope) || want.CgroupInode == 0 || want.LaunchNotBefore.IsZero() || !want.StopClaimedAt.After(want.LaunchNotBefore) ||
		want.StopSettledAt.Before(want.StopClaimedAt) || now.Before(want.StopSettledAt) ||
		now.Before(state.PeerCertificates[0].NotBefore) || !now.Before(state.PeerCertificates[0].NotAfter) {
		return fail()
	}
	if json.Unmarshal(raw, &r) != nil || r.Version != Version || r.Scope != want.Scope {
		return fail()
	}
	// Exact re-encoding rejects unknown/missing fields, duplicates,
	// trailing data, whitespace, and alternative encodings.
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	began, startOK := wireTime(r.StartedAt)
	sealed, sealOK := wireTime(r.SealedAt)
	if !startOK || !sealOK || began.Before(want.LaunchNotBefore) ||
		!sealed.After(began) || !sealed.Before(want.StopClaimedAt) ||
		!now.Before(sealed.Add(sealLifetime)) || !now.Before(began.Add(captureLifetime)) ||
		len(r.Points) < 2 || len(r.Points) > maxPoints {
		return fail()
	}
	var prevBefore, prevAfter time.Time
	var lastCPU *uint64
	for _, p := range r.Points {
		before, beforeOK := wireTime(p.Before)
		after, afterOK := wireTime(p.After)
		if p.Inode != want.CgroupInode || p.Device != want.CgroupDevice || !beforeOK || !afterOK || before.Before(began) || after.After(sealed) || after.Before(before) ||
			after.Sub(before) > maxGap || (p.CPU == nil && p.RAM == nil) ||
			(!prevAfter.IsZero() && (before.Before(prevAfter) || !after.After(prevAfter) || after.Sub(prevBefore) > maxGap)) ||
			(p.CPU != nil && lastCPU != nil && *p.CPU < *lastCPU) {
			return fail()
		}
		prevBefore, prevAfter = before, after
		if p.CPU != nil {
			lastCPU = p.CPU
		}
	}
	if sealed.Sub(prevAfter) > maxGap {
		return fail()
	}
	return r, nil
}

func wireTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil && t.Year() >= 2000 && t.Year() <= 2100 && t.UTC().Format(time.RFC3339Nano) == s
}

func validScope(s Scope) bool {
	return permitID(s.PermitID) && hash(s.ParentClaimID) && hash(s.EnvelopeDigest) && hash(s.DomainID) &&
		hash(s.PolicyDigest) && s.ReconciliationEpoch > 0 && s.DomainBindingSequence > 0 &&
		validUUID(s.ResourceID) && validUUID(s.BootID) && s.InitStartTicks > 0 &&
		hash(s.ManifestDigest) && hash(s.StockSourceIdentity) && validUUID(s.StockPoolID) && validUUID(s.StockInstanceID) &&
		s.RunnerAgentID > 0 && hash(s.StopClaimID) && hash(s.StopIntentDigest) && validUUID(s.StopOperationID)
}

func validUUID(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
			continue
		}
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func hash(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func permitID(value string) bool { return len(value) == 32 && hash(value+value) }

func peer(state *tls.ConnectionState, expected string) bool {
	if state == nil || !state.HandshakeComplete || state.Version != tls.VersionTLS13 ||
		len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return false
	}
	leaf := state.PeerCertificates[0]
	digest := sha256.Sum256(leaf.Raw)
	if hex.EncodeToString(digest[:]) != expected {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) > 0 && chain[0] != nil && chain[0].Equal(leaf) {
			return true
		}
	}
	return false
}
