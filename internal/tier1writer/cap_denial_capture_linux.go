//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const (
	CapDenialCaptureVersion = "tier1-shared-cap-denial-diagnostic/v1"
	maxCapDenialWireBytes   = 16 << 10
	capDenialCaptureBudget  = 10 * time.Second
)

var ErrCapDenialCaptureInput = errors.New("exact cap-one group, candidate, occupying request key, policy revision and decision sequence required")

// CapDenialCapture is a redacted later ledger observation, not a claim that a
// write was refused atomically, a GitHub job was identified, or an installed
// writer was qualified. Unconfirmed results carry no observed counts or keys.
type CapDenialCapture struct {
	Schema                 string                       `json:"schema"`
	Result                 string                       `json:"result"`
	ExpectedGroupID        string                       `json:"expected_group_id"`
	ExpectedPolicyRevision int64                        `json:"expected_policy_revision"`
	DecisionAuditSequence  int64                        `json:"decision_audit_sequence"`
	CandidateSHA256        string                       `json:"candidate_sha256"`
	LineageSHA256          string                       `json:"lineage_sha256"`
	Observation            *CapDenialCaptureObservation `json:"observation,omitempty"`
}

type CapDenialCaptureObservation struct {
	Kind                      string    `json:"kind"`
	ReadOnly                  bool      `json:"read_only"`
	ObservedAt                time.Time `json:"observed_at"`
	AuditSequence             int64     `json:"audit_sequence"`
	GroupRunnerLimit          int64     `json:"group_runner_limit"`
	ChargedGroupRunners       int64     `json:"charged_group_runners"`
	RequestedRunners          int64     `json:"requested_runners"`
	OccupyingRequestKeySHA256 string    `json:"occupying_request_key_sha256"`
}

func capDenialCanonicalHash(s string) bool {
	if len(s) != 64 || strings.Trim(s, "0") == "" {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s
}

func capDenialLabel(s string) bool {
	if len(s) == 0 || len(s) > 128 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("._-", c)) {
			return false
		}
	}
	return true
}

// ValidateCapDenialCaptureInput can be used before opening allocator credentials.
// It does not replace the writer's canonical candidate and role checks.
func ValidateCapDenialCaptureInput(req ObserveCapDenialRequest, expectedGroupID string) error {
	spec := req.CandidateSpec
	if req.ExpectedLineageID != "" || !capDenialLabel(expectedGroupID) || !capDenialCanonicalHash(req.ExpectedChargedRunner) ||
		req.ExpectedPolicyRevision < 1 || req.DecisionAuditSequence < 1 || spec.HostBindingSequence < 1 ||
		!capDenialLabel(spec.Host) || !capDenialLabel(spec.Authority.Controller) ||
		!capDenialLabel(spec.Authority.PoolID) || !capDenialLabel(spec.Authority.ProviderName) ||
		!capDenialCanonicalHash(spec.Authority.ClientFingerprint) || spec.Resources.Runners != 1 ||
		spec.Resources.CPU < 0 || spec.Resources.RAM < 0 || spec.Resources.Disk < 0 {
		return ErrCapDenialCaptureInput
	}
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > maxCapDenialWireBytes {
		return ErrCapDenialCaptureInput
	}
	return nil
}

// CaptureSharedCapDenial sends one request to the existing read-only allocator
// route over the strictly pinned Writer client. The response itself, rather
// than a derived ledger status or a guessed allocation, is the data source.
// There is no grant cycle, no relookup after change, and no alternate route.
// Its narrower size and timeout limits are local to the diagnostic capture.
func (c *Client) CaptureSharedCapDenial(ctx context.Context, req ObserveCapDenialRequest, expectedGroupID string) (CapDenialCapture, error) {
	var zero CapDenialCapture
	if err := ValidateCapDenialCaptureInput(req, expectedGroupID); err != nil {
		return zero, err
	}
	if c == nil || c.http == nil || ctx == nil || ctx.Err() != nil || !capDenialCanonicalHash(c.serverFP) || !capDenialCanonicalHash(c.lineage) {
		return zero, ErrUnavailable
	}
	u, err := url.Parse(c.endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" ||
		u.Path != "" || u.RawPath != "" || u.Opaque != "" {
		return zero, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, capDenialCaptureBudget)
	defer cancel()
	// The independent client config, never the private candidate file, supplies
	// the required lineage pin. Older writers reject it; no fallback is used.
	req.ExpectedLineageID = c.lineage
	raw, err := json.Marshal(req)
	if err != nil || len(raw) > maxCapDenialWireBytes {
		return zero, ErrCapDenialCaptureInput
	}
	q, err := http.NewRequestWithContext(ctx, http.MethodPost, c.endpoint+RouteObserveCapDenial, bytes.NewReader(raw))
	if err != nil {
		return zero, ErrUnavailable
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("Accept", "application/json")
	q.GetBody = nil // no retry body or redirect replay
	res, err := c.http.Do(q)
	if err != nil {
		return zero, ErrUnavailable
	}
	defer res.Body.Close()
	if leaf := verifiedPeerLeaf(res.TLS); leaf == nil || !equalDigest(LeafFingerprint(leaf), c.serverFP) {
		return zero, ErrUnauthorized
	}
	switch res.StatusCode {
	case http.StatusForbidden:
		return zero, ErrForbidden
	case http.StatusUnauthorized:
		return zero, ErrUnauthorized
	case http.StatusConflict:
		return zero, ErrConflict
	case http.StatusOK:
	default:
		return zero, ErrUnavailable
	}
	contentType := res.Header.Values("Content-Type")
	if len(contentType) != 1 || contentType[0] != "application/json" || len(res.Header.Values("Content-Encoding")) != 0 ||
		res.ContentLength > maxCapDenialWireBytes {
		return zero, ErrUnavailable
	}
	payload, err := io.ReadAll(io.LimitReader(res.Body, maxCapDenialWireBytes+1))
	if err != nil || len(payload) == 0 || len(payload) > maxCapDenialWireBytes || ctx.Err() != nil {
		return zero, ErrUnavailable
	}
	var response ObserveCapDenialResponse
	if err := json.Unmarshal(payload, &response); err != nil {
		return zero, ErrUnavailable
	}
	// The existing writer emits one json.Encoder struct record. Requiring those
	// precise bytes rejects missing/unknown/duplicate keys and shape drift.
	canonical, err := json.Marshal(response)
	if err != nil || !bytes.Equal(append(canonical, '\n'), payload) || !equalDigest(response.LineageID, c.lineage) {
		return zero, ErrUnavailable
	}
	out, err := projectCapDenialCapture(req, expectedGroupID, response)
	if err != nil {
		return zero, err
	}
	out.LineageSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte(response.LineageID)))
	return out, nil
}

func projectCapDenialCapture(req ObserveCapDenialRequest, group string, reply ObserveCapDenialResponse) (CapDenialCapture, error) {
	candidate, err := json.Marshal(req.CandidateSpec)
	if err != nil {
		return CapDenialCapture{}, ErrCapDenialCaptureInput
	}
	out := CapDenialCapture{
		Schema: CapDenialCaptureVersion, Result: "not_observed", ExpectedGroupID: group,
		ExpectedPolicyRevision: req.ExpectedPolicyRevision, DecisionAuditSequence: req.DecisionAuditSequence,
		CandidateSHA256: fmt.Sprintf("%x", sha256.Sum256(candidate)),
	}
	obs := reply.Observation
	if !reply.Denied {
		if obs != (admission.SharedGroupCapReadOnlyObservation{}) {
			return CapDenialCapture{}, ErrUnavailable
		}
		return out, nil
	}
	a := obs.OccupyingRunner
	if obs.ObservationKind != admission.SharedGroupCapReadOnlyObservationKind || !obs.ReadOnly ||
		obs.ObservedAt.IsZero() || !obs.OccupyingRunnerBound || a.RequestKey != req.ExpectedChargedRunner ||
		obs.GroupID != group || a.GroupID != group || a.Host == "" || a.Pool == "" ||
		obs.PolicyRevision != req.ExpectedPolicyRevision || obs.AuditSequence != req.DecisionAuditSequence || !obs.MatchesDecisionSequence ||
		obs.RequestedRunners != 1 || obs.GroupRunnerLimit != 1 || obs.ChargedGroupRunners != 1 ||
		a.ChargedRunners != 1 || a.GroupRunners != 1 || !a.ObservedAt.Equal(obs.ObservedAt) {
		return out, nil
	}
	out.Result = "observed"
	out.Observation = &CapDenialCaptureObservation{
		Kind: obs.ObservationKind, ReadOnly: true, ObservedAt: obs.ObservedAt.UTC(), AuditSequence: obs.AuditSequence,
		GroupRunnerLimit: obs.GroupRunnerLimit, ChargedGroupRunners: obs.ChargedGroupRunners, RequestedRunners: obs.RequestedRunners,
		OccupyingRequestKeySHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(a.RequestKey))),
	}
	return out, nil
}
