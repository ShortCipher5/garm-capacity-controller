package main

import (
	"bytes"
	"context"
	"path/filepath"
	"slices"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func validDirIntentPath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/"
}

type guardedDirGrantIntent struct {
	RequestKey string                  `json:"request_key"`
	Lease      dircustody.LeaseRequest `json:"lease_request"`
}

// The shared planner selects demand and enforces group/repo/host limits.
// This dispatcher can submit a single exact dir allocation for the selected
// pool or preserve the existing stock issue path for other pools. The file is
// only a transport for the enforcer's short-lived signed custody permit.
func guardedDirAllocator(writer *tier1writer.Client, intents map[string]string, lanePools []string) brokerinput.ActiveGrantIssuer {
	return func(ctx context.Context, generation uint64, batch admission.BrokerGrantBatch) (brokerinput.GrantCycleResult, error) {
		var legacy []admission.BrokerGrantSpec
		var dir *admission.BrokerGrantSpec
		for _, spec := range batch.Grants {
			if intents[spec.Authority.PoolID] == "" && !slices.Contains(lanePools, spec.Authority.PoolID) {
				legacy = append(legacy, spec)
			} else if dir == nil {
				copy := spec
				dir = &copy
			}
		}
		if len(legacy) > 0 {
			if dir != nil {
				batch.Grants = legacy
				batch.ID = tier1writer.DeterministicOperationID("dir-filter-legacy", batch.ID)
			}
			id := tier1writer.DeterministicOperationID("active-grant-cycle", batch.ID)
			result, err := writer.IssueGrants(ctx, id, generation, batch)
			return brokerinput.GrantCycleResult{BatchID: batch.ID, Grants: result.Grants}, err
		}
		if dir == nil {
			return brokerinput.GrantCycleResult{}, nil
		}
		var intent guardedDirGrantIntent
		if path := intents[dir.Authority.PoolID]; path != "" {
			raw, err := securefiles.Read(path, 16384)
			if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &intent) != nil ||
				!isLowerHex32(intent.RequestKey) || intent.Lease.PreStart != nil {
				return brokerinput.GrantCycleResult{}, tier1writer.ErrFenced
			}
		}
		batch.Grants = []admission.BrokerGrantSpec{*dir}
		batch.ID = tier1writer.DeterministicOperationID("dir-grant-batch", batch.ID+"\x00"+intent.RequestKey)
		op := tier1writer.DeterministicOperationID("dir-grant-operation", batch.ID)
		result, err := writer.IssueGuardedDirGrant(ctx, tier1writer.GuardedDirGrantRequest{
			MutationHeader: tier1writer.MutationHeader{OperationID: op, Generation: generation},
			Batch:          batch, RequestKey: intent.RequestKey, LeaseRequest: intent.Lease,
		})
		return brokerinput.GrantCycleResult{BatchID: batch.ID, Grants: result.Grants}, err
	}
}
