//go:build linux

package laneprovision

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Production wiring for the unattended-replenishment lane provisioner (#916).
// ProductionEffects implements Effects against the existing authorized paths:
// writer planning state and the runtime lane-attach RPC for the writer side,
// the host-local dircustody.AllocateStorage for storage, and strict
// operator-rendered config for eligibility and pause/drain. The provisioner
// never holds signing material: every mutation is separately authorized by
// the writer's own enrollment validation or the host custodian's own
// custody boundary.

// WriterLaneAPI is the writer RPC surface the provisioner uses.
type WriterLaneAPI interface {
	ReadPlanningState(ctx context.Context) (tier1writer.PlanningStateResponse, error)
	AttachGuardedDirLane(ctx context.Context, req tier1writer.GuardedDirLaneAttachRequest) (tier1writer.MutationReceipt, error)
	// ReserveDirLane atomically claims the shared group slot in the writer
	// ledger before any staging effect runs; ReleaseDirLane frees it from
	// the verified release path. Both are idempotent for the owning lane.
	ReserveDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReserveRequest) (tier1writer.GuardedDirLaneReserveResponse, error)
	ReleaseDirLane(ctx context.Context, req tier1writer.GuardedDirLaneReleaseRequest) (tier1writer.MutationReceipt, error)
}

var _ WriterLaneAPI = (*tier1writer.Client)(nil)

// AllocateFunc runs the host-local guarded storage allocation. Production
// passes dircustody.AllocateStorage; tests substitute an exact fake.
type AllocateFunc func(ctx context.Context, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error)

// PriorLookup returns the allocation digest a fresh lane supersedes (the
// sealed previous epoch), or "" for a first epoch. Implemented by the daemon
// from the provisioner journal.
type PriorLookup func(key LaneKey) (string, error)

// DemandItem is one admitted, approved, queued workflow demand. Queue order
// is oldest first; allocation always takes the oldest item for the group.
// DemandItem is one admitted, approved, queued workflow demand. Queue order
// is oldest first; allocation always takes the oldest item for the group.
// The exact repository, workflow definition and queued job are bound
// together: a job id is not a workflow definition id.
type DemandItem struct {
	// Persisted before the reservation RPC to preserve exact retries across upgrades.
	BackingBytes         uint64    `json:"backing_bytes,omitempty"`
	WaitOnly             bool      `json:"wait_only,omitempty"`
	PlannedHost          string    `json:"planned_host,omitempty"`
	PlanningSequence     int64     `json:"planning_sequence,omitempty"`
	PlanUntil            time.Time `json:"plan_until,omitzero"`
	CandidatePoolIDs     []string  `json:"candidate_pool_ids,omitempty"`
	GroupID              string    `json:"group_id"`
	RepositoryNumericID  int64     `json:"repository_numeric_id"`
	WorkflowDefinitionID int64     `json:"workflow_definition_id"`
	WorkflowJobID        int64     `json:"workflow_job_id"`
}

// DemandSource reports admitted queued demand and lanes the writer already
// released (candidates to seal).
type DemandSource interface {
	Queued(ctx context.Context) ([]DemandItem, error)
	Released(ctx context.Context) ([]LaneKey, error)
}

// HostConfig is the operator-rendered onboarding template for one enrolled
// host. It carries no secrets: public pins and endpoints only.
type HostConfig struct {
	PoolScoped         bool    `json:"pool_scoped,omitempty"`
	Host               string  `json:"host"`
	AllowedWorkflowIDs []int64 `json:"allowed_workflow_ids,omitempty"`

	CustodianPrivateAddress string `json:"custodian_private_address,omitempty"`

	LeaseEndpoint         string `json:"lease_endpoint"`
	LeaseServerKeySHA256  string `json:"lease_server_key_sha256"`
	ReaderEndpoint        string `json:"reader_endpoint,omitempty"`
	OwnerEndpoint         string `json:"owner_endpoint"`
	OwnerKey              string `json:"owner_public_key_hex"`
	StorageKey            string `json:"storage_public_key_hex"`
	PolicyGeneration      uint64 `json:"policy_generation"`
	ExclusionPolicySHA256 string `json:"exclusion_policy_sha256"`
	// RequireGenerationPolicy selects protected birth: no static fallback is
	// valid, and the authoritative birth result must include its policy hash.
	RequireGenerationPolicy bool   `json:"require_generation_policy,omitempty"`
	FreeFloorBytes          uint64 `json:"free_floor_bytes"`
	// OnboardedMarker must exist (regular file, mode 0600) for the host to
	// be eligible; one-time host onboarding writes it.
	OnboardedMarker  string `json:"onboarded_marker,omitempty"`
	OnboardingConfig string `json:"onboarding_config,omitempty"`
	OnboardingSHA256 string `json:"onboarding_sha256,omitempty"`
	// Allocation is the rendered storage template; AllocationID, Controller,
	// GroupID, Host and RepositoryID are substituted per lane.
	Allocation dircustody.AllocateSpec `json:"allocation"`
}

// ProductionConfig is the strict operator-rendered wiring config for one
// provisioner instance (one controller, one shared-cap group set).
type ProductionConfig struct {
	Controller string `json:"controller"`
	// AllowedRepositories maps a group ID to its rollout-approved numeric
	// repository IDs; AllowedWorkflows to approved workflow IDs. Both are
	// enforced numerically (no name matching).
	AllowedRepositories map[string][]int64 `json:"allowed_repositories"`
	AllowedWorkflows    map[string][]int64 `json:"allowed_workflows"`
	// RepositoryIDs maps a numeric repository ID to the GARM repository UUID
	// recorded into the allocation. Rendered at repo onboarding.
	RepositoryIDs map[int64]string `json:"repository_ids"`
	Hosts         []HostConfig     `json:"hosts"`
	PauseFile     string           `json:"pause_file"`
	DrainFile     string           `json:"drain_file"`
}

func validHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// Validate enforces the wiring invariants before any effect runs.
func (c ProductionConfig) Validate() error {
	if c.Controller == "" || len(c.Hosts) == 0 || len(c.AllowedRepositories) == 0 || len(c.AllowedRepositories) != len(c.AllowedWorkflows) {
		return ErrHeld
	}
	repoUUIDs := map[string]bool{}
	for numeric, uuid := range c.RepositoryIDs {
		if numeric <= 0 || uuid == "" || repoUUIDs[uuid] {
			return ErrHeld
		}
		repoUUIDs[uuid] = true
	}
	for group, repos := range c.AllowedRepositories {
		if group == "" || len(repos) == 0 || len(c.AllowedWorkflows[group]) == 0 {
			return ErrHeld
		}
		for _, r := range repos {
			if r <= 0 || c.RepositoryIDs[r] == "" {
				return ErrHeld
			}
		}
	}
	for group, flows := range c.AllowedWorkflows {
		if group == "" || len(flows) == 0 {
			return ErrHeld
		}
		for _, w := range flows {
			if w <= 0 {
				return ErrHeld
			}
		}
	}
	hosts := map[LaneKey]struct{}{}
	pools := map[string]bool{}
	for _, h := range c.Hosts {
		if h.Host == "" || !dircustody.CommissionedEndpointOK(h.LeaseEndpoint, h.CustodianPrivateAddress) ||
			(h.ReaderEndpoint != "" && !dircustody.CommissionedEndpointOK(h.ReaderEndpoint, h.CustodianPrivateAddress)) || h.OwnerEndpoint == "" ||
			!validHex64(h.LeaseServerKeySHA256) || !validHex64(h.OwnerKey) || !validHex64(h.StorageKey) ||
			h.PolicyGeneration == 0 ||
			(h.RequireGenerationPolicy && h.ExclusionPolicySHA256 != "") ||
			(!h.RequireGenerationPolicy && !validHex64(h.ExclusionPolicySHA256)) || (h.OnboardedMarker == "" && h.OnboardingConfig == "" || (h.OnboardingConfig != "") != validHex64(h.OnboardingSHA256)) {
			return ErrHeld
		}
		k := h.key(c.Controller, h.Allocation.GroupID)
		if _, dup := hosts[k]; dup || pools[h.Host+"\x00"+h.Allocation.GARMPoolID] {
			return ErrHeld
		}
		hosts[k] = struct{}{}
		pools[h.Host+"\x00"+h.Allocation.GARMPoolID] = true
		seen := map[int64]bool{}
		for _, wf := range h.AllowedWorkflowIDs {
			if wf <= 0 || seen[wf] || !slices.Contains(c.AllowedWorkflows[h.Allocation.GroupID], wf) {
				return ErrHeld
			}
			seen[wf] = true
		}
		if dircustody.ValidateAllocateSpec(h.Allocation) != nil {
			return ErrHeld
		}
	}
	return nil
}

// ProductionEffects implements Effects for the provisioner.
type ProductionEffects struct {
	// HostReadiness verifies the commissioned host through the protected local platform.
	HostReadiness func(context.Context) error
	cfg           ProductionConfig
	writer        WriterLaneAPI
	demand        DemandSource
	allocate      AllocateFunc
	prior         PriorLookup
}

func NewProductionEffects(cfg ProductionConfig, writer WriterLaneAPI, demand DemandSource, allocate AllocateFunc, prior PriorLookup) (*ProductionEffects, error) {
	if cfg.Validate() != nil || writer == nil || demand == nil || allocate == nil {
		return nil, ErrHeld
	}
	return &ProductionEffects{cfg: cfg, writer: writer, demand: demand, allocate: allocate, prior: prior}, nil
}

func (h HostConfig) key(controller, group string) LaneKey {
	key := LaneKey{Host: h.Host, GroupID: group, Controller: controller}
	if h.PoolScoped {
		key.Pool = h.Allocation.GARMPoolID
	}
	return key
}
func (e *ProductionEffects) hostConfig(key LaneKey) (HostConfig, bool) {
	for _, h := range e.cfg.Hosts {
		if h.Host == key.Host && h.key(key.Controller, key.GroupID).Pool == key.Pool {
			return h, true
		}
	}
	return HostConfig{}, false
}

func (e *ProductionEffects) Paused(ctx context.Context) (bool, string, error) {
	for _, gate := range []struct{ path, reason string }{{e.cfg.DrainFile, "drain"}, {e.cfg.PauseFile, "paused"}} {
		if gate.path == "" {
			continue
		}
		if _, err := os.Lstat(gate.path); err == nil {
			return true, gate.reason, nil
		} else if !os.IsNotExist(err) {
			return true, "", HoldError{Class: "authority_unavailable", Err: err}
		}
	}
	return false, "", nil
}

// Eligible gates host/workflow eligibility from the rendered config:
// rollout-approved numeric repo/workflow allowlists and the one-time
// onboarding marker. It never mutates anything.
func (e *ProductionEffects) Eligible(ctx context.Context, key LaneKey) error {
	host, ok := e.hostConfig(key)
	if !ok {
		return ErrIneligible
	}
	if key.Controller != e.cfg.Controller || len(e.cfg.AllowedRepositories[key.GroupID]) == 0 || len(e.cfg.AllowedWorkflows[key.GroupID]) == 0 {
		return ErrIneligible
	}
	if e.HostReadiness != nil {
		if err := e.HostReadiness(ctx); err != nil {
			return HoldError{Class: "host_unavailable", Err: err}
		}
	} else if host.OnboardingConfig != "" {
		var config dircustody.OnboardingConfig
		raw, err := securefiles.Read(host.OnboardingConfig, 1<<16)
		if err != nil {
			return HoldError{Class: "host_unavailable", Err: err}
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		var extra any
		if dec.Decode(&config) != nil || dec.Decode(&extra) != io.EOF || config.Host != key.Host || config.Digest() != host.OnboardingSHA256 {
			return ErrIneligible
		}
		if !dircustody.CheckHostOnboarding(ctx, config).EligibleForSharedScaling {
			return HoldError{Class: "host_unavailable", Err: ErrIneligible}
		}
	}
	if host.OnboardedMarker != "" {
		st, err := os.Lstat(host.OnboardedMarker)
		if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return ErrIneligible
		}
	}
	return nil
}

// Reserve claims the shared group slot in the writer's ledger BEFORE any
// allocation, enrollment or attach runs. The claim is atomic and durable:
// the writer checks the shared limits and enforces the commissioned lane limit
// inside the same BEGIN IMMEDIATE transaction that records it,
// bound to the exact lane, epoch and admitted work. Retries reuse the same
// deterministic operation id, so a lost acknowledgement replays the original
// reservation instead of claiming twice. The reservation transfers to the
// placement charge in the grant transaction, so the slot is occupied exactly
// once across reserve, transfer and release.
func (e *ProductionEffects) Reserve(ctx context.Context, key LaneKey, laneID string, item DemandItem) (json.RawMessage, error) {
	host, ok := e.hostConfig(key)
	if !ok || !e.admits(key, host, item) {
		return nil, ErrIneligible
	}
	planning, err := e.writer.ReadPlanningState(ctx)
	if err != nil {
		return nil, beforeMutation{HoldError{Class: "authority_unavailable", Err: err}}
	}
	operation := laneReserveOperationID(laneID)
	requestKey := laneAllocationID(key)
	if item.WaitOnly {
		// Distinguish waiting jobs on the same lane epoch in the bounded
		// observation history. This key can never authorize an allocation.
		requestKey = admission.DirLaneWaitKey(requestKey, item.RepositoryNumericID, item.WorkflowJobID)
		operation = requestKey
	}
	res, err := e.writer.ReserveDirLane(ctx, tier1writer.GuardedDirLaneReserveRequest{
		BackingBytes:     item.BackingBytes,
		WaitOnly:         item.WaitOnly,
		PlanningSequence: item.PlanningSequence, PlanUntil: item.PlanUntil,
		MutationHeader: tier1writer.MutationHeader{
			OperationID: operation, Generation: planning.Generation,
		},
		Reservation: admission.DirLaneReservation{
			LaneID: laneID, Controller: key.Controller, GroupID: key.GroupID, Host: key.Host, Epoch: key.Epoch,
			RepositoryNumericID: item.RepositoryNumericID, WorkflowDefinitionID: item.WorkflowDefinitionID,
			WorkflowJobID: item.WorkflowJobID, Pool: host.Allocation.GARMPoolID, RequestKey: requestKey,
		},
	})
	if err != nil {
		if errors.Is(err, tier1writer.ErrSuccessorAdmissionRequired) {
			return nil, HoldError{Class: SuccessorAdmissionRequired, Err: err}
		}
		if errors.Is(err, admission.ErrBrokerConflict) {
			return nil, HoldError{Class: "lane_plan_changed", Err: err}
		}
		if errors.Is(err, admission.ErrDirLaneCapacityHeld) {
			return nil, HoldError{Class: "capacity_in_flight", Err: err}
		}
		return nil, HoldError{Class: "lane_reserve_refused", Err: err}
	}
	if item.WaitOnly {
		return nil, HoldError{Class: "capacity_in_flight", Err: ErrHeld}
	}
	row := res.Reservation
	if row.LaneID != laneID || row.Host != key.Host || row.Epoch != key.Epoch || row.Controller != key.Controller || row.GroupID != key.GroupID ||
		row.Pool != host.Allocation.GARMPoolID || row.RequestKey != laneAllocationID(key) || row.RepositoryNumericID != item.RepositoryNumericID ||
		row.WorkflowDefinitionID != item.WorkflowDefinitionID || row.WorkflowJobID != item.WorkflowJobID || row.State != "reserved" || row.Generation != planning.Generation {
		return nil, HoldError{Class: "lane_reserve_uncertain", Err: ErrHeld}
	}
	rec, _ := json.Marshal(map[string]any{
		"lane_id": laneID, "group_id": key.GroupID, "epoch": key.Epoch, "generation": res.Reservation.Generation,
		"state": res.Reservation.State, "reserved_at": time.Now().UTC(), "pool": row.Pool, "request_key": row.RequestKey,
		// The durable reserved identity: later phases and restart resume
		// this exact work even if the queue changes.
		"repository_numeric_id": item.RepositoryNumericID, "workflow_definition_id": item.WorkflowDefinitionID,
		"workflow_job_id": item.WorkflowJobID,
	})
	return rec, nil
}

func laneReserveOperationID(laneID string) string {
	sum := sha256.Sum256([]byte("garm-dir-lane-reserve/v1\x00" + laneID))
	return hex.EncodeToString(sum[:])
}

func laneReleaseOperationID(laneID string) string {
	sum := sha256.Sum256([]byte("garm-dir-lane-release/v1\x00" + laneID))
	return hex.EncodeToString(sum[:])
}

// Release frees the writer-owned reservation from the verified release
// path (Seal runs only after the writer confirmed the release exactly
// once). The writer refuses to free a reservation already transferred to a
// placement charge, so ambiguous retirement cannot free capacity here.
func (e *ProductionEffects) Release(ctx context.Context, key LaneKey, laneID string) error {
	planning, err := e.writer.ReadPlanningState(ctx)
	if err != nil {
		return HoldError{Class: "authority_unavailable", Err: err}
	}
	if _, err := e.writer.ReleaseDirLane(ctx, tier1writer.GuardedDirLaneReleaseRequest{
		MutationHeader: tier1writer.MutationHeader{
			OperationID: laneReleaseOperationID(laneID), Generation: planning.Generation,
		},
		LaneID: laneID,
	}); err != nil {
		return HoldError{Class: "lane_release_refused", Err: err}
	}
	return nil
}

// SelectDemand preserves stock queue order and pool eligibility. An
// observed job can only replenish a pool GARM selected for its repository
// and labels. The writer rechecks its own authenticated bindings.
func (e *ProductionEffects) SelectDemand(ctx context.Context, key LaneKey) (DemandItem, error) {
	host, ok := e.hostConfig(key)
	if !ok {
		return DemandItem{}, ErrIneligible
	}
	queued, err := e.demand.Queued(ctx)
	if err != nil {
		return DemandItem{}, HoldError{Class: "authority_unavailable", Err: err}
	}
	for _, item := range queued {
		if e.admits(key, host, item) {
			item.BackingBytes = host.Allocation.AllocatedBytes
			return item, nil
		}
	}
	return DemandItem{}, HoldError{Class: "no_admitted_demand", Err: ErrIneligible}
}

func (e *ProductionEffects) admits(key LaneKey, host HostConfig, item DemandItem) bool {
	return (item.PlannedHost == "" || item.PlannedHost == key.Host) && item.GroupID == key.GroupID && item.WorkflowJobID > 0 &&
		containsInt64(e.cfg.AllowedRepositories[key.GroupID], item.RepositoryNumericID) &&
		containsInt64(e.cfg.AllowedWorkflows[key.GroupID], item.WorkflowDefinitionID) &&
		(len(host.AllowedWorkflowIDs) == 0 || slices.Contains(host.AllowedWorkflowIDs, item.WorkflowDefinitionID)) &&
		(item.CandidatePoolIDs == nil || e.cfg.RepositoryIDs[item.RepositoryNumericID] == host.Allocation.RepositoryID && slices.Contains(item.CandidatePoolIDs, host.Allocation.GARMPoolID))
}

// Allocate runs the host-local storage allocation for the lane's exact
// operation identity. The durable reservation record — not a fresh queue
// read — supplies the repository, workflow definition and job, so a queue
// reorder or removal between phases and across restart cannot switch the
// operation to different work.
func (e *ProductionEffects) Allocate(ctx context.Context, key LaneKey, reservation json.RawMessage) (json.RawMessage, error) {
	host, ok := e.hostConfig(key)
	if !ok {
		return nil, HoldError{Class: "ineligible", Err: ErrIneligible}
	}
	var reserved struct {
		Pool                 string `json:"pool"`
		RequestKey           string `json:"request_key"`
		RepositoryNumericID  int64  `json:"repository_numeric_id"`
		WorkflowDefinitionID int64  `json:"workflow_definition_id"`
		WorkflowJobID        int64  `json:"workflow_job_id"`
	}
	if err := json.Unmarshal(reservation, &reserved); err != nil ||
		reserved.RepositoryNumericID <= 0 || reserved.WorkflowDefinitionID <= 0 || reserved.WorkflowJobID <= 0 {
		return nil, HoldError{Class: "reservation_identity_missing", Err: errors.New("durable reservation identity missing or incomplete")}
	}
	// Original #917 journals lack the pool/request binding. A current
	// authenticated row can confirm it; a local job id or historical path
	// can never authorize new storage on its own.
	if reserved.Pool == "" && reserved.RequestKey == "" {
		reader, ok := e.writer.(LaneStatusReader)
		if !ok {
			return nil, admission.ErrDirLaneUpgradeRequired
		}
		planning, err := e.writer.ReadPlanningState(ctx)
		if err != nil {
			return nil, beforeMutation{HoldError{Class: "authority_unavailable", Err: err}}
		}
		row, err := reader.ReadDirLaneStatus(ctx, tier1writer.GuardedDirLaneStatusRequest{Generation: planning.Generation, RequestKey: laneAllocationID(key)})
		if err != nil || row.State != "reserved" || row.LaneID != key.id() || row.Host != key.Host || row.Controller != key.Controller ||
			row.GroupID != key.GroupID || row.Epoch != key.Epoch || row.RepositoryNumericID != reserved.RepositoryNumericID ||
			row.WorkflowDefinitionID != reserved.WorkflowDefinitionID || row.WorkflowJobID != reserved.WorkflowJobID {
			return nil, admission.ErrDirLaneUpgradeRequired
		}
		reserved.Pool = row.Pool
		reserved.RequestKey = row.RequestKey
	}
	if reserved.Pool != host.Allocation.GARMPoolID || reserved.RequestKey != laneAllocationID(key) {
		return nil, admission.ErrDirLaneUpgradeRequired
	}
	if !containsInt64(e.cfg.AllowedRepositories[key.GroupID], reserved.RepositoryNumericID) ||
		!containsInt64(e.cfg.AllowedWorkflows[key.GroupID], reserved.WorkflowDefinitionID) {
		return nil, HoldError{Class: "policy_denied", Err: errors.New("reserved work left the approved allowlists")}
	}
	repoUUID := e.cfg.RepositoryIDs[reserved.RepositoryNumericID]
	if repoUUID == "" {
		return nil, HoldError{Class: "policy_denied", Err: errors.New("repository not onboarded")}
	}
	spec := host.Allocation
	spec.AllocationID = laneAllocationID(key)
	spec.Controller = key.Controller
	spec.GroupID = key.GroupID
	spec.Host = key.Host
	spec.RepositoryID = repoUUID
	res, err := e.allocate(ctx, spec)
	if errors.Is(err, dircustody.ErrSuccessorOwnerUnavailable) {
		return nil, HoldError{Class: "successor_owner_unavailable", Err: err}
	}
	if err != nil {
		return nil, HoldError{Class: "allocation_phase_hold", Err: err}
	}
	if res.Allocation.ID != spec.AllocationID || res.Allocation.RequestKey != spec.AllocationID || res.Allocation.Host != spec.Host ||
		res.Allocation.Controller != spec.Controller || res.Allocation.GroupID != spec.GroupID || res.Allocation.GARMPoolID != spec.GARMPoolID ||
		res.Allocation.RepositoryID != spec.RepositoryID {
		return nil, HoldError{Class: "allocation_identity_conflict", Err: ErrHeld}
	}
	raw, err := json.Marshal(res)
	if err != nil {
		return nil, HoldError{Class: "allocation_phase_hold", Err: err}
	}
	return raw, nil
}

func laneAllocationID(key LaneKey) string {
	return admission.DirLaneIdentity(key).AllocationID()
}

// EnrollGeneration stages the wire-safe lane delta (the prior lookup runs mid-Drive, so the PriorLookup closure must be flock-free; Provisioner.SealedAllocationDigest reads the immutable archive without locking): the exact allocation
// identity with both public pins and the deployed writer-side policy pins.
// The writer's lane-attach handler performs the durable generation
// enrollment during AttachRoute.
func (e *ProductionEffects) EnrollGeneration(ctx context.Context, key LaneKey, allocation json.RawMessage) (json.RawMessage, error) {
	host, ok := e.hostConfig(key)
	if !ok {
		return nil, HoldError{Class: "ineligible", Err: ErrIneligible}
	}
	var res dircustody.AllocationResult
	if err := json.Unmarshal(allocation, &res); err != nil {
		return nil, HoldError{Class: "allocation_phase_hold", Err: errors.New("allocation record missing")}
	}
	a := res.Allocation
	if !a.Valid() || !a.Staged() || a.RequestKey == "" {
		return nil, HoldError{Class: "allocation_phase_hold", Err: errors.New("allocation identity incomplete")}
	}
	policySHA := host.ExclusionPolicySHA256
	if host.RequireGenerationPolicy && res.ExclusionPolicySHA256 == "" {
		return nil, HoldError{Class: "allocation_identity_conflict", Err: ErrHeld}
	}
	if res.ExclusionPolicySHA256 != "" {
		if !validHex64(res.ExclusionPolicySHA256) || res.ExclusionPolicySHA256 == strings.Repeat("0", 64) {
			return nil, HoldError{Class: "allocation_identity_conflict", Err: ErrHeld}
		}
		policySHA = res.ExclusionPolicySHA256
	}
	delta := tier1writer.GuardedDirLaneAttachRequest{
		RequestKey: a.RequestKey,
		Route: admission.GuardedDirRoute{
			Allocation:            a,
			OwnerKey:              host.OwnerKey,
			StorageKey:            host.StorageKey,
			FreeFloor:             host.FreeFloorBytes,
			PolicyGeneration:      host.PolicyGeneration,
			ExclusionPolicySHA256: policySHA,
		},
		LeaseEndpoint:              host.LeaseEndpoint,
		LeaseServerKeySHA256:       host.LeaseServerKeySHA256,
		ReaderEndpoint:             host.ReaderEndpoint,
		OwnerEndpoint:              host.OwnerEndpoint,
		SupersedesAllocationSHA256: "",
	}
	if e.prior != nil && key.Epoch > 1 {
		digest, err := e.prior(key)
		if err != nil {
			return nil, HoldError{Class: "authority_unavailable", Err: err}
		}
		delta.SupersedesAllocationSHA256 = digest
		delta.Route.PreviousAllocationSHA = digest
	}
	raw, err := json.Marshal(delta)
	if err != nil {
		return nil, HoldError{Class: "effect_failed", Err: err}
	}
	return raw, nil
}

// AttachRoute sends the staged delta through the writer's runtime lane-attach
// RPC. The writer re-runs the full enrollment validation (policy pins, owner
// epoch, generation fence, provider authorization) and refuses anything not
// superseding the exact original; a refusal holds here with the class intact.
func (e *ProductionEffects) AttachRoute(ctx context.Context, key LaneKey, allocation, generation json.RawMessage) (json.RawMessage, error) {
	var delta tier1writer.GuardedDirLaneAttachRequest
	if err := json.Unmarshal(generation, &delta); err != nil {
		return nil, HoldError{Class: "generation_enrollment_rejected", Err: errors.New("lane delta record missing")}
	}
	planning, err := e.writer.ReadPlanningState(ctx)
	if err != nil {
		return nil, beforeMutation{HoldError{Class: "authority_unavailable", Err: err}}
	}
	delta.MutationHeader = tier1writer.MutationHeader{OperationID: tier1writer.DeterministicOperationID("dir-lane-attach", key.id()), Generation: planning.Generation}
	receipt, err := e.writer.AttachGuardedDirLane(ctx, delta)
	if err != nil {
		return nil, HoldError{Class: "lane_attach_refused", Err: err}
	}
	if receipt.OperationID != delta.OperationID || receipt.Generation != delta.Generation {
		return nil, HoldError{Class: "lane_attach_uncertain", Err: ErrHeld}
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return nil, HoldError{Class: "effect_failed", Err: err}
	}
	return raw, nil
}

// CommissionBroker verifies the lane is attached with the writer's receipt;
// the actual broker commission runs inside the writer's protected stock
// CREATE path (RecordGuardedDirBrokerCommission) for the exact allocation,
// which no provisioner may invoke directly.
func (e *ProductionEffects) CommissionBroker(ctx context.Context, key LaneKey, allocation json.RawMessage) (json.RawMessage, error) {
	var res dircustody.AllocationResult
	if err := json.Unmarshal(allocation, &res); err != nil || res.Allocation.RequestKey == "" {
		return nil, HoldError{Class: "commissioning_refused", Err: errors.New("allocation record missing")}
	}
	raw, err := json.Marshal(map[string]any{
		"request_key": res.Allocation.RequestKey, "commissioning": "writer_protected_create_path", "observed_at": time.Now().UTC(),
	})
	if err != nil {
		return nil, HoldError{Class: "effect_failed", Err: err}
	}
	return raw, nil
}

func containsInt64(list []int64, v int64) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// DriveDemand is the production entry point: seal lanes the writer released,
// then drive the oldest queued demand group to one ready lane on the first
// eligible host with a free epoch. Hosts with a live or held lane keep their
// charge and are never displaced. The report names the ready lane and every
// hold reason so operators can see why capacity is unavailable.
func (p *Provisioner) DriveDemand(ctx context.Context, cfg ProductionConfig, demand DemandSource) (DriveReport, error) {
	var report DriveReport
	report.Holds = map[string]string{}
	if ctx == nil || ctx.Err() != nil || cfg.Validate() != nil || demand == nil {
		return report, ErrHeld
	}
	released, err := demand.Released(ctx)
	if err != nil {
		return report, HoldError{Class: "authority_unavailable", Err: err}
	}
	for _, key := range released {
		if err := p.Seal(ctx, key); err != nil {
			report.hold(key, "seal_failed")
			continue
		}

	}
	queued, err := demand.Queued(ctx)
	if errors.Is(err, capacitybroker.ErrSnapshot) {
		// Inventory and the writer can temporarily disagree during
		// reconciliation. Hold new work and recover any journalled operation.
		queued = nil
		for _, host := range cfg.Hosts {
			report.hold(host.key(cfg.Controller, host.Allocation.GroupID), "planning_snapshot_unavailable")
		}
	} else if err != nil {
		var hold HoldError
		if errors.As(err, &hold) {
			return report, err
		}
		return report, HoldError{Class: "authority_unavailable", Err: err}
	}
	groups := []string{}
	seen := map[string]struct{}{}
	for _, item := range queued {
		if _, dup := seen[item.GroupID]; !dup {
			seen[item.GroupID] = struct{}{}
			groups = append(groups, item.GroupID)
		}
	}
	// A committed or uncertain operation can outlive the queue observation.
	// Finish its own reconciliation even when GARM has already locked the job.
	for group := range cfg.AllowedRepositories {
		if _, ok := seen[group]; ok {
			continue
		}
		for _, host := range cfg.Hosts {
			st, err := p.LaneStatus(host.key(cfg.Controller, group))
			if err != nil {
				return report, err
			}
			if !st.Sealed && !st.terminalReady() && (st.Demand != nil || len(st.Records["reserving"]) != 0) {
				groups = append(groups, group)
				break
			}
		}
	}
	for _, group := range groups {
		for _, host := range cfg.Hosts {
			key := host.key(cfg.Controller, group)
			cur, err := p.LaneStatus(key)
			if err != nil {
				report.hold(key, Classify(err))
				continue
			}
			occupied := false
			switch {
			case cur.Key.Epoch == 0:
				key.Epoch = 1
			case cur.Sealed:
				key.Epoch = cur.Key.Epoch + 1
			case cur.terminalReady():
				// A staged lane this drive did not create is occupied by
				// the writer's placement/charge domain; new demand waits
				// for its verified release and seal rather than displacing
				// it or binding a second host.
				key = cur.Key
				report.hold(key, "lane_occupied")
				occupied = true
			default:
				// A held lane resumes the SAME operation when its
				// obstruction clears; a charge it holds is never displaced
				// by a replacement.
				key.Epoch = cur.Key.Epoch
			}
			if occupied {
				// A ready lane has no new allocation phase. Still deliver one
				// eligible waiting job to the writer's observation-only check.
				if effects, ok := p.fx.(*ProductionEffects); ok {
					for _, item := range queued {
						if item.WaitOnly && effects.admits(cur.Key, host, item) {
							item.BackingBytes = host.Allocation.AllocatedBytes
							if _, err := effects.Reserve(ctx, cur.Key, cur.Key.id(), item); err != nil {
								report.hold(key, Classify(err))
							}
							break
						}
					}
				}
				continue
			}
			st, err := p.Drive(ctx, key)
			// A sibling can advance the audit sequence repeatedly while
			// reserving, enrolling and attaching. Back off across that burst.
			// Only a definite reservation refusal clears demand and permits
			// fresh selection. Never retry an uncertain effect here.
			for i := 0; i < maxLaneReplans && errors.Is(err, ErrHeld) && st.HoldPhase == "reserving" && st.HoldReason == "lane_plan_changed" && st.Demand == nil; i++ {
				select {
				case <-ctx.Done():
					return report, ctx.Err()
				case <-time.After((10 * time.Millisecond) << i):
				}
				st, err = p.Drive(ctx, key)
			}
			if err != nil {
				reason := st.HoldReason
				if reason == "" {
					reason = Classify(err)
				}
				report.hold(key, reason)
				if reason == "retry_budget_exhausted" {
					report.Exhausted = append(report.Exhausted, RetryDiagnostic{
						LaneID: key.id(), Host: key.Host, Epoch: key.Epoch, Phase: st.HoldPhase,
						Attempts: st.Attempts[st.HoldPhase], Failure: st.LastEffectFailure,
					})
				}
				continue
			}
			if !st.terminalReady() {
				report.hold(key, "invalid_checkpoint")
				continue
			}
			report.Ready = &key
			break
		}
		if report.Ready != nil {
			break
		}
	}
	return report, nil
}

// At most 630 ms of backoff per lane per poll, excluding fresh observations.
const maxLaneReplans = 6

// RetryDiagnostic is read-only. A blank failure means the cause was not
// recorded, for example on a prior version or an interrupted final RPC.
type RetryDiagnostic struct {
	LaneID   string
	Host     string
	Epoch    uint64
	Phase    string
	Attempts int
	Failure  string
}

// DriveReport names the lane that reached ready and every host hold reason.
type DriveReport struct {
	Ready     *LaneKey
	Holds     map[string]string
	LaneHolds []LaneHold        `json:",omitempty"`
	Exhausted []RetryDiagnostic `json:",omitempty"`
}

// LaneHold records the exact epoch when known. Pre-selection holds
// identify the pool and host before any epoch has been read.
type LaneHold struct {
	Key    LaneKey
	Reason string
}

func (r *DriveReport) hold(key LaneKey, reason string) {
	for _, h := range r.LaneHolds {
		if h.Key == key && h.Reason == reason {
			return
		}
	}
	r.LaneHolds = append(r.LaneHolds, LaneHold{key, reason})
	// Preserve a deterministic host summary for existing consumers.
	old := r.Holds[key.Host]
	if old == "" || reason == "seal_failed" || old != "seal_failed" && reason < old {
		r.Holds[key.Host] = reason
	}
}

// DemandFileSource is the production DemandSource seam: the operator's
// existing demand pipeline writes a strict JSON demand file (mode 0600) and
// the provisioner polls it. Queued items are admitted, approved workflow
// demand in oldest-first order; Released lanes are listed by the writer's
// release evidence pipeline in the same file.
type DemandFileSource struct {
	Path string
}

type demandFile struct {
	Queued   []DemandItem `json:"queued"`
	Released []LaneKey    `json:"released"`
}

func (s DemandFileSource) read() (demandFile, error) {
	var out demandFile
	if s.Path == "" {
		return out, ErrHeld
	}
	raw, err := securefiles.Read(s.Path, 1<<20)
	if err != nil {
		return out, HoldError{Class: "authority_unavailable", Err: err}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(&out) != nil || dec.Decode(&extra) != io.EOF {
		return demandFile{}, ErrHeld
	}
	for _, item := range out.Queued {
		if item.GroupID == "" || item.RepositoryNumericID <= 0 || item.WorkflowDefinitionID <= 0 || item.WorkflowJobID <= 0 {
			return demandFile{}, ErrHeld
		}
	}
	return out, nil
}

func (s DemandFileSource) Queued(ctx context.Context) ([]DemandItem, error) {
	f, err := s.read()
	if err != nil {
		return nil, err
	}
	return f.Queued, nil
}

func (s DemandFileSource) Released(ctx context.Context) ([]LaneKey, error) {
	f, err := s.read()
	if err != nil {
		return nil, err
	}
	for _, key := range f.Released {
		if !key.valid() {
			return nil, ErrHeld
		}
	}
	return f.Released, nil
}

// AllocationID is the stable public request key shared with the trusted
// host generation producer. It is not evidence of an existing reservation.
func (key LaneKey) AllocationID() string { return laneAllocationID(key) }

// ReservationID is the writer lane identifier bound to the same durable key.
func (key LaneKey) ReservationID() string { return key.id() }
