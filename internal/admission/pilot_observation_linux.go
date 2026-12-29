package admission

import (
	"context"
	"database/sql"
	"sort"
	"time"
)

// PilotWriterObservation is exported by the ledger custodian or the authenticated
// operator client. It is evidence for independent review, never a writer grant.
type PilotWriterObservation struct {
	ObservedAt   time.Time
	Status       Tier1ActiveStatusReport
	DormantPools []string               `json:",omitempty"`
	Prospective  *ProspectivePilotProof `json:",omitempty"`
}

// InspectDormantPilot refuses even historical grants or reservations. The
// pilot has not dispatched a single job yet. Use the normal lineage-checked
// transaction and never open a migrated writer through this path.
func (s *SQLiteStore) InspectDormantPilot(ctx context.Context) (PilotWriterObservation, error) {
	if s == nil || s.runtimeID == "" || s.ActiveTier1WriterBound() {
		return PilotWriterObservation{}, ErrRuntimeLineage
	}
	out := PilotWriterObservation{ObservedAt: time.Now().UTC(), Status: Tier1ActiveStatusReport{State: "dormant", LineageID: s.runtimeID}}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		var version int
		if tx.QueryRow("PRAGMA user_version").Scan(&version) != nil || version != 32 {
			return ErrRuntimeLineage
		}
		c, ready, epoch, nonce, err := sqliteMetadata(tx)
		if err != nil || ready || epoch != 0 || nonce != "" || len(c.Hosts) != 2 || len(c.Pools) != 2 || dormantBirthHistoryClear(tx) != nil {
			return ErrDenied
		}
		seen := map[string]bool{}
		for pool, binding := range c.Pools {
			if len(binding.Hosts) != 1 || c.Hosts[binding.Hosts[0]].Mode != "disabled" || seen[binding.Hosts[0]] {
				return ErrDenied
			}
			seen[binding.Hosts[0]] = true
			out.DormantPools = append(out.DormantPools, pool)
		}
		sort.Strings(out.DormantPools)
		return nil
	})
	if err != nil {
		return PilotWriterObservation{}, err
	}
	return out, nil
}
