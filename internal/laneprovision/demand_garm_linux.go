//go:build linux

package laneprovision

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// GarmDemandSource is the production demand and release seam (#916): queued,
// admitted workflow demand comes from the same observed GARM demand the
// grant cycle uses (brokerinput), and writer-verified releases come from the
// writer's released reservation rows for the exact lane allocations — never
// from an operator-edited file and never from raw job completion.
// DemandObserver is the production demand observation surface
// (*garmapi.DemandClient implements it).
type DemandObserver interface {
	Observe(ctx context.Context) (garmapi.DemandObservation, error)
}

type GarmDemandSource struct {
	// Demand observes queued workflow jobs from GARM. Locked jobs are
	// already being placed and are not new demand.
	Demand DemandObserver
	// Planning supplies the writer generation required by reservation reads.
	Planning WriterLaneAPI
	// Status reads writer-verified release records by exact request key.
	Status LaneStatusReader
	// GroupID is the shared-cap group this daemon serves.
	GroupID string
	// NumericByGarmRepo maps the GARM repository identifier observed on
	// queued jobs to the rollout-approved numeric repository ID. Rendered
	// from the same onboarding config as ProductionConfig.RepositoryIDs.
	NumericByGarmRepo map[string]int64
	// Definitions resolves the authoritative numeric workflow definition ID
	// for a queued job. A job id is not a workflow definition id; without
	// this binding the work is not admissible.
	Definitions func(ctx context.Context, garmRepoID string, jobID int64) (int64, error)
	// ReadyLanes returns this daemon's ready lanes with their exact
	// allocation request keys, for writer-verified release checks.
	ReadyLanes func(ctx context.Context) ([]ReadyLaneBinding, error)
}

// LaneStatusReader reads the writer reservation after verified release.
type LaneStatusReader interface {
	ReadDirLaneStatus(context.Context, tier1writer.GuardedDirLaneStatusRequest) (admission.DirLaneReservation, error)
}

// ReadyLaneBinding pairs a ready lane with the exact allocation the writer
// admitted for it.
type ReadyLaneBinding struct {
	Key        LaneKey `json:"key"`
	RequestKey string  `json:"request_key"`
}

func (s GarmDemandSource) Queued(ctx context.Context) ([]DemandItem, error) {
	if s.Demand == nil || s.GroupID == "" || len(s.NumericByGarmRepo) == 0 || s.Definitions == nil {
		return nil, ErrHeld
	}
	obs, err := s.Demand.Observe(ctx)
	if err != nil {
		return nil, HoldError{Class: "authority_unavailable", Err: err}
	}
	var out []DemandItem
	var lookupError error
	for _, job := range obs.Jobs {
		if job.Locked || len(job.CandidatePoolIDs) == 0 {
			continue
		}
		numeric, ok := s.NumericByGarmRepo[job.RepositoryID]
		if !ok {
			continue // not a rollout-approved repository
		}
		definitionID, err := s.Definitions(ctx, job.RepositoryID, job.WorkflowJobID)
		if err != nil {
			lookupError = err
			continue
		}
		if definitionID <= 0 {
			continue // workflow definition unresolvable: not admissible
		}
		out = append(out, DemandItem{
			GroupID:              s.GroupID,
			RepositoryNumericID:  numeric,
			WorkflowDefinitionID: definitionID,
			WorkflowJobID:        job.WorkflowJobID,
			CandidatePoolIDs:     job.CandidatePoolIDs,
		})
	}
	if len(out) == 0 && lookupError != nil {
		return nil, HoldError{Class: "workflow_lookup_unavailable", Err: lookupError}
	}
	return out, nil
}

// Released lists lanes whose exact allocation carries a writer-verified
// released reservation row. Any read error or missing record keeps the lane
// queued: ambiguous or absent evidence never frees capacity.
func (s GarmDemandSource) Released(ctx context.Context) ([]LaneKey, error) {
	if s.Status == nil || s.Planning == nil || s.ReadyLanes == nil {
		return nil, ErrHeld
	}
	lanes, err := s.ReadyLanes(ctx)
	if err != nil || len(lanes) == 0 {
		return nil, err
	}
	planning, err := s.Planning.ReadPlanningState(ctx)
	if err != nil {
		return nil, HoldError{Class: "authority_unavailable", Err: err}
	}
	var out []LaneKey
	for _, lane := range lanes {
		row, err := s.Status.ReadDirLaneStatus(ctx, tier1writer.GuardedDirLaneStatusRequest{Generation: planning.Generation, RequestKey: lane.RequestKey})
		if err == nil && row.State == "released" && row.RequestKey == lane.RequestKey && row.LaneID == lane.Key.id() &&
			row.Host == lane.Key.Host && row.GroupID == lane.Key.GroupID && row.Controller == lane.Key.Controller && row.Epoch == lane.Key.Epoch {
			out = append(out, lane.Key)
		}
	}
	return out, nil
}

// ReadyLaneBindings derives the live epoch directly from each journal. An
// independently updated index can lose a host or pair a stale epoch with
// the next allocation following a crash.
func (p *Provisioner) ReadyLaneBindings(ctx context.Context) ([]ReadyLaneBinding, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrHeld
	}
	dirs, err := os.ReadDir(p.root)
	if err != nil {
		return nil, err
	}
	var out []ReadyLaneBinding
	for _, dir := range dirs {
		if !dir.IsDir() || !validHex64(dir.Name()) {
			continue
		}
		lk, err := lockLane(filepath.Join(p.root, dir.Name()))
		if err != nil {
			return nil, err
		}
		st, err := readLane(lk)
		lk.Close()
		if err != nil {
			return nil, err
		}
		if !st.terminalReady() {
			continue
		}
		var res dircustody.AllocationResult
		if st.Key.dirID() != dir.Name() || json.Unmarshal(st.Records["allocating"], &res) != nil || res.Allocation.RequestKey != laneAllocationID(st.Key) {
			return nil, ErrHeld
		}
		out = append(out, ReadyLaneBinding{Key: st.Key, RequestKey: res.Allocation.RequestKey})
	}
	return out, nil
}
