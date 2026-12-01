//go:build linux

package nativecontrol

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

// This is an unregistered boundary contract, not a transport, ledger write,
// evidence publisher, or native authorization route.
const (
	neutralWireVersion = "native-neutral-capture/v1"
	neutralWireLimit   = 64 << 10
	neutralWirePoints  = cihealth.MaxAllocationWindowPoints
	neutralWireMaxGap  = cihealth.MaxJobResourceGap
)

var errNeutralWire = errors.New("neutral capture handoff unavailable")

type neutralWireScope struct {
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

type neutralWirePoint struct {
	Before string  `json:"before"`
	After  string  `json:"after"`
	CPU    *uint64 `json:"cpu_ns"`
	RAM    *uint64 `json:"ram_bytes"`
}

type neutralWireRequest struct {
	Version   string             `json:"version"`
	Scope     neutralWireScope   `json:"scope"`
	StartedAt string             `json:"started_at"`
	SealedAt  string             `json:"sealed_at"`
	Points    []neutralWirePoint `json:"points"`
}

// The future ledger must construct this from its own current, transactionally
// verified receipts and originally accepted boot witness. It must never derive
// any member from the submitted request. In particular, a CA-signed leaf or a
// successful STOP alone cannot establish which guest boot produced the points.
type neutralWireExpectation struct {
	scope           neutralWireScope
	ownerLeaf       string
	launchNotBefore time.Time
	stopClaimedAt   time.Time
	stopSettledAt   time.Time
}

// checkNeutralWire intentionally requires a live verified TLS state and the
// exact enrolled owner leaf already used by the claim protocol. It does not
// acknowledge receipt, publish metrics, or consume the durable ledger slot.
// A caller must not expose it until the same ledger transaction can both
// rebuild the independent expectation and consume the sole permit slot; a
// cache entry or hash of this request is not the replay key.
func checkNeutralWire(raw []byte, state *tls.ConnectionState, want neutralWireExpectation, now time.Time) (neutralWireRequest, error) {
	var r neutralWireRequest
	fail := func() (neutralWireRequest, error) { return neutralWireRequest{}, errNeutralWire }
	if len(raw) == 0 || len(raw) > neutralWireLimit || !hash(want.ownerLeaf) || !peer(state, want.ownerLeaf) ||
		!validNeutralWireScope(want.scope) || want.launchNotBefore.IsZero() || !want.stopClaimedAt.After(want.launchNotBefore) ||
		want.stopSettledAt.Before(want.stopClaimedAt) || now.Before(want.stopSettledAt) ||
		now.Before(state.PeerCertificates[0].NotBefore) || !now.Before(state.PeerCertificates[0].NotAfter) {
		return fail()
	}
	if decodeCanonical(raw, &r) != nil || r.Version != neutralWireVersion || r.Scope != want.scope {
		return fail()
	}
	// The shared decoder permits surrounding white space for existing RPCs;
	// this new wire contract intentionally permits one exact byte sequence.
	canonical, err := json.Marshal(r)
	if err != nil || !bytes.Equal(raw, canonical) {
		return fail()
	}
	began, startOK := neutralWireTime(r.StartedAt)
	sealed, sealOK := neutralWireTime(r.SealedAt)
	if !startOK || !sealOK || began.Before(want.launchNotBefore) ||
		!sealed.After(began) || !sealed.Before(want.stopClaimedAt) ||
		!now.Before(sealed.Add(ownerSealLifetime)) || !now.Before(began.Add(ownerCaptureLifetime)) ||
		len(r.Points) < 2 || len(r.Points) > neutralWirePoints {
		return fail()
	}
	var prevBefore, prevAfter time.Time
	var lastCPU *uint64
	for _, p := range r.Points {
		before, beforeOK := neutralWireTime(p.Before)
		after, afterOK := neutralWireTime(p.After)
		if !beforeOK || !afterOK || before.Before(began) || after.After(sealed) || after.Before(before) ||
			after.Sub(before) > neutralWireMaxGap || (p.CPU == nil && p.RAM == nil) ||
			(!prevAfter.IsZero() && (before.Before(prevAfter) || !after.After(prevAfter) || after.Sub(prevBefore) > neutralWireMaxGap)) ||
			(p.CPU != nil && lastCPU != nil && *p.CPU < *lastCPU) {
			return fail()
		}
		prevBefore, prevAfter = before, after
		if p.CPU != nil {
			lastCPU = p.CPU
		}
	}
	if sealed.Sub(prevAfter) > neutralWireMaxGap {
		return fail()
	}
	return r, nil
}

func neutralWireTime(s string) (time.Time, bool) {
	t, err := time.Parse(time.RFC3339Nano, s)
	return t, err == nil && t.Year() >= 2000 && t.Year() <= 2100 && t.UTC().Format(time.RFC3339Nano) == s
}

func validNeutralWireScope(s neutralWireScope) bool {
	return permitID(s.PermitID) && hash(s.ParentClaimID) && hash(s.EnvelopeDigest) && hash(s.DomainID) &&
		hash(s.PolicyDigest) && s.ReconciliationEpoch > 0 && s.DomainBindingSequence > 0 &&
		neutralWireUUID(s.ResourceID) && neutralWireUUID(s.BootID) && s.InitStartTicks > 0 &&
		hash(s.ManifestDigest) && hash(s.StockSourceIdentity) && neutralWireUUID(s.StockPoolID) && neutralWireUUID(s.StockInstanceID) &&
		s.RunnerAgentID > 0 && hash(s.StopClaimID) && hash(s.StopIntentDigest) && neutralWireUUID(s.StopOperationID)
}

func neutralWireUUID(s string) bool {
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
