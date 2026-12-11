//go:build linux

package laneprovision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// GarmDemandSource is the production demand and release seam (#916): queued,
// admitted workflow demand comes from the same observed GARM demand the
// grant cycle uses (brokerinput), and writer-verified releases come from the
// writer's retained delete records for the exact lane allocations — never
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
	// Planning supplies the writer generation required by retained reads.
	Planning WriterLaneAPI
	// Retained reads writer-verified release records by exact request key.
	Retained RetainedReleaseReader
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

// RetainedReleaseReader reads the writer's retained delete evidence.
type RetainedReleaseReader interface {
	ReadGuardedDirRetainedDelete(ctx context.Context, req tier1writer.GuardedDirRetainedDeleteRequest) (admission.DirDeleteRecord, error)
}

var _ RetainedReleaseReader = (*tier1writer.Client)(nil)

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
	for _, job := range obs.Jobs {
		if job.Locked {
			continue
		}
		numeric, ok := s.NumericByGarmRepo[job.RepositoryID]
		if !ok {
			continue // not a rollout-approved repository
		}
		definitionID, err := s.Definitions(ctx, job.RepositoryID, job.WorkflowJobID)
		if err != nil || definitionID <= 0 {
			continue // workflow definition unresolvable: not admissible
		}
		out = append(out, DemandItem{
			GroupID:              s.GroupID,
			RepositoryNumericID:  numeric,
			WorkflowDefinitionID: definitionID,
			WorkflowJobID:        job.WorkflowJobID,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].WorkflowJobID < out[j].WorkflowJobID })
	return out, nil
}

// Released lists lanes whose exact allocation carries a writer-verified
// retained release record. Any read error or missing record keeps the lane
// queued: ambiguous or absent evidence never frees capacity.
func (s GarmDemandSource) Released(ctx context.Context) ([]LaneKey, error) {
	if s.Retained == nil || s.Planning == nil || s.ReadyLanes == nil {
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
		if _, err := s.Retained.ReadGuardedDirRetainedDelete(ctx, tier1writer.GuardedDirRetainedDeleteRequest{
			Generation: planning.Generation, RequestKey: lane.RequestKey,
		}); err == nil {
			out = append(out, lane.Key)
		}
	}
	return out, nil
}

// trackLane durably records a driven lane key in the provisioner root so the
// daemon can enumerate its own lanes after a restart.
func (p *Provisioner) trackLane(key LaneKey) {
	if p == nil {
		return
	}
	keys, _ := p.trackedLanes()
	for _, k := range keys {
		if k == key {
			return
		}
	}
	keys = append(keys, key)
	raw, err := json.Marshal(keys)
	if err != nil {
		return
	}
	tmp := filepath.Join(p.root, ".lanes-index-writing")
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, filepath.Join(p.root, "lanes.index"))
}

func (p *Provisioner) trackedLanes() ([]LaneKey, error) {
	raw, err := securefiles.Read(filepath.Join(p.root, "lanes.index"), 1<<20)
	if err != nil {
		return nil, err
	}
	var keys []LaneKey
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(&keys) != nil || !errors.Is(dec.Decode(&extra), io.EOF) {
		return nil, ErrHeld
	}
	return keys, nil
}

// ReadyLaneBindings returns the daemon's tracked lanes that are ready, with
// the exact allocation request key from each durable journal. The journal is
// the identity source; the writer's retained record for that request key is
// the only release evidence that seals a lane.
func (p *Provisioner) ReadyLaneBindings(ctx context.Context) ([]ReadyLaneBinding, error) {
	if p == nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrHeld
	}
	keys, err := p.trackedLanes()
	if err != nil {
		return nil, nil // no tracked lanes yet
	}
	var out []ReadyLaneBinding
	for _, key := range keys {
		lk, err := lockLane(p.laneDir(key))
		if err != nil {
			continue
		}
		st, err := readLane(lk)
		lk.Close()
		if err != nil || !st.terminalReady() {
			continue
		}
		alloc, ok := st.Records["allocating"]
		if !ok || len(alloc) == 0 {
			continue
		}
		var res dircustody.AllocationResult
		if json.Unmarshal(alloc, &res) != nil || res.Allocation.RequestKey == "" {
			continue
		}
		out = append(out, ReadyLaneBinding{Key: key, RequestKey: res.Allocation.RequestKey})
	}
	return out, nil
}
