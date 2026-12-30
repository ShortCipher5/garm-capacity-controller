//go:build linux

// Package tier1writer implements the separately operated Tier 1 production
// writer service and its typed, role-separated mTLS 1.3 RPC client.
//
// The writer service owns the sole writable copy of the canonical v33 active
// Tier 1 SQLite ledger on its own persistent storage outside both the gateway
// and Incus host restore domains. Gateway, allocator, native owners, and
// operators never open the canonical active ledger directly for writes.
package tier1writer

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

const (
	RouteStatus                           = "/v1/tier1/status"
	RoutePlanningState                    = "/v1/tier1/planning-state"
	RouteGrantState                       = "/v1/tier1/grant-state"
	RouteIssueGrants                      = "/v1/tier1/grants/issue"
	RouteRetireGrant                      = "/v1/tier1/grants/retire"
	RouteObserveCapDenial                 = "/v1/tier1/grants/observe-denial"
	RouteStockAdmit                       = "/v1/tier1/stock/admit"
	RouteGatewaySuccessorExclusionAcquire = "/v1/tier1/operator/gateway-successor-exclusion/acquire"
	RouteGatewaySuccessorExclusionRelease = "/v1/tier1/operator/gateway-successor-exclusion/release"
	RouteOperatorPause                    = "/v1/tier1/operator/pause"
	RouteOperatorResume                   = "/v1/tier1/operator/resume"
	RouteOperatorFence                    = "/v1/tier1/operator/fence"
	RouteHandoverPrepare                  = "/v1/tier1/operator/handover/prepare"
	RouteHandoverCommit                   = "/v1/tier1/operator/handover/commit"
)

var (
	ErrUnavailable        = errors.New("tier1 writer authority unavailable")
	ErrUnauthorized       = errors.New("tier1 writer authentication failed")
	ErrForbidden          = errors.New("tier1 writer role or scope forbidden")
	ErrConflict           = errors.New("tier1 writer conflict, stale generation, or altered replay")
	ErrFenced             = errors.New("tier1 writer authority fenced or inactive")
	ErrGrantsPaused       = errors.New("tier1 writer new grant issuance paused")
	ErrUnresolvedHandover = errors.New("tier1 writer handover blocked by unresolved mutations")
	ErrDenied             = errors.New("tier1 writer admission denied")
	ErrNotFound           = errors.New("tier1 writer instance not found")
)

type MutationHeader struct {
	OperationID string `json:"operation_id"`
	Generation  uint64 `json:"generation"`
}

func (h MutationHeader) writerGeneration() uint64 { return h.Generation }

const expectedWriterLineageHeader = "X-Garm-Tier1-Expected-Lineage"

type MutationReceipt struct {
	OperationID   string `json:"operation_id"`
	Generation    uint64 `json:"generation"`
	Replayed      bool   `json:"replayed"`
	AuditSequence int64  `json:"audit_sequence"`
}

type LanePlanningRoute struct {
	// Keep the route visible for wait explanations. A first-birth policy
	// cannot compete for the next free slot after durable promotion.
	SuccessorHeld bool    `json:"successor_held,omitempty"`
	Host          string  `json:"host"`
	Group         string  `json:"group"`
	Workflows     []int64 `json:"workflow_ids"`
}

type PlanningStateResponse struct {
	SuspendedDirPools  map[string]bool                  `json:"suspended_dir_pools,omitempty"`
	PreparationPools   map[string]string                `json:"preparation_pools,omitempty"`
	ReadyDirJobs       map[string]int64                 `json:"ready_dir_jobs,omitempty"`
	ConcurrentDirPools bool                             `json:"concurrent_dir_pools,omitempty"`
	WorkflowBoundPools map[string]bool                  `json:"workflow_bound_pools,omitempty"`
	LaneRoutes         map[string]LanePlanningRoute     `json:"lane_routes,omitempty"`
	LaneWork           []admission.LanePlanningWork     `json:"lane_work,omitempty"`
	Generation         uint64                           `json:"generation"`
	State              admission.BrokerGrantState       `json:"state"`
	Charges            []admission.BrokerPlanningCharge `json:"charges"`
}

type GrantStateResponse struct {
	Generation uint64                     `json:"generation"`
	State      admission.BrokerGrantState `json:"state"`
}

type IssueGrantsRequest struct {
	MutationHeader
	Batch               admission.BrokerGrantBatch `json:"batch"`
	ExpectedOwnerEpochs map[string]string          `json:"expected_owner_epochs,omitempty"`
}

type IssueGrantsResponse struct {
	MutationReceipt
	Grants []admission.BrokerGrant `json:"grants"`
}

type RetireGrantRequest struct {
	MutationHeader
	GrantID           string `json:"grant_id"`
	Expire            bool   `json:"expire"`
	RequireSuperseded bool   `json:"require_superseded"`
}

type RetireGrantResponse struct {
	MutationReceipt
	GrantID string `json:"grant_id"`
	State   string `json:"state"`
}

type ObserveCapDenialRequest struct {
	CandidateSpec          admission.BrokerGrantSpec `json:"candidate_spec"`
	DecisionAuditSequence  int64                     `json:"decision_audit_sequence"`
	ExpectedPolicyRevision int64                     `json:"expected_policy_revision"`
	ExpectedChargedRunner  string                    `json:"expected_charged_runner"`
	ExpectedLineageID      string                    `json:"expected_lineage_id,omitempty"`
}

type ObserveCapDenialResponse struct {
	Denied      bool                                        `json:"denied"`
	Observation admission.SharedGroupCapReadOnlyObservation `json:"observation"`
	LineageID   string                                      `json:"lineage_id,omitempty"`
}

type StockAdmitRequest struct {
	MutationHeader
	Placement     admission.PlacementRequest       `json:"placement"`
	Authority     admission.StockProviderAuthority `json:"authority"`
	CommandDigest string                           `json:"command_digest"`
}

type StockAdmitResponse struct {
	MutationReceipt
	Plan admission.ExecutionPlan `json:"plan"`
}

type OperatorPauseRequest struct {
	MutationHeader
}

type OperatorFenceRequest struct {
	MutationHeader
	Reason string `json:"reason"`
}

type OperatorAuthorityResponse struct {
	MutationReceipt
	Authority admission.Tier1WriterAuthorityState `json:"authority"`
}

type HandoverPrepareRequest struct {
	MutationHeader
	RequestID     string `json:"request_id"`
	ToAuthorityID string `json:"to_authority_id"`
}

type HandoverCommitRequest struct {
	MutationHeader
	RequestID      string `json:"request_id"`
	NextGeneration uint64 `json:"next_generation"`
	ToAuthorityID  string `json:"to_authority_id"`
}

type HandoverResponse struct {
	MutationReceipt
	Handover admission.Tier1HandoverReceipt `json:"handover"`
}

type errorEnvelope struct {
	Code  string `json:"code"`
	Error string `json:"error"`
}

// CanonicalRequestDigest computes a domain-separated SHA-256 digest of an
// operation payload for durable idempotency and altered-replay detection.
func CanonicalRequestDigest(opKind string, payload any) (string, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	h.Write([]byte("tier1-writer-op/v1\x00"))
	h.Write([]byte(opKind))
	h.Write([]byte{0})
	h.Write(raw)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// DeterministicOperationID derives a 64-hex operation ID from a stable domain
// and caller-scoped unique identifier.
func DeterministicOperationID(domain, key string) string {
	sum := sha256.Sum256([]byte("tier1-op-id/v1\x00" + domain + "\x00" + key))
	return hex.EncodeToString(sum[:])
}

type GatewaySuccessorExclusionReleaseRequest struct {
	Release   admission.GatewaySuccessorExclusionRelease
	Signature string
}
