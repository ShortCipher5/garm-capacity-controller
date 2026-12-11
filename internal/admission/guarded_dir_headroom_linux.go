package admission

import (
	"context"
	"database/sql"
	"math"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedDirAssessment is an observation from a private offline ledger and
// a separately authenticated sample. No live admission or release follows
// from this command. All host charges are counted conservatively.
type GuardedDirAssessment struct {
	StorageBackend    string     `json:"storage_backend"`
	Topology          string     `json:"topology"`
	AllocationSHA256  string     `json:"allocation_sha256"`
	WriteEligibility  string     `json:"write_eligibility"`
	HeadroomStatus    string     `json:"headroom_status"`
	GroupRunnerStatus string     `json:"group_runner_status"`
	PolicyRevision    int64      `json:"policy_revision"`
	ObservedAt        *time.Time `json:"physical_observed_at,omitempty"`
	AvailableBytes    *uint64    `json:"physical_available_bytes,omitempty"`
	FreeFloorBytes    uint64     `json:"free_floor_bytes"`
	CandidateBytes    uint64     `json:"candidate_bytes"`
	HostCharged       Resources  `json:"host_charged"`
	GroupCharged      Resources  `json:"group_charged"`
	GroupLimit        Resources  `json:"group_limit"`
}

func meetsDirHeadroom(available, floor, candidate uint64, chargedMiB int64) bool {
	const mib = 1 << 20
	if floor == 0 || candidate == 0 || chargedMiB < 0 || uint64(chargedMiB) > math.MaxUint64/mib || available < floor {
		return false
	}
	budget := available - floor
	charged := uint64(chargedMiB) * mib
	return charged <= budget && candidate <= budget-charged
}

// AssessGuardedDirSQLiteFile performs no writable opens. The candidate is
// evaluated before a reservation. An existing request keeps its charge and
// cannot be treated as a new candidate by this command.
func AssessGuardedDirSQLiteFile(ctx context.Context, source string, a nativeidentity.DirAllocation, sample nativeidentity.DirHeadroomEvidence, floorBytes uint64) (GuardedDirAssessment, error) {
	if ctx == nil || !a.Valid() || floorBytes == 0 {
		return GuardedDirAssessment{}, ErrDenied
	}
	path, err := sqliteRuntimePrivatePath(source, true)
	if err != nil {
		return GuardedDirAssessment{}, err
	}
	s := &SQLiteStore{path: path, now: time.Now}
	return s.assessGuardedDir(ctx, a, sample, floorBytes)
}

func (s *SQLiteStore) assessGuardedDir(ctx context.Context, a nativeidentity.DirAllocation, sample nativeidentity.DirHeadroomEvidence, floorBytes uint64) (GuardedDirAssessment, error) {
	out := GuardedDirAssessment{StorageBackend: nativeidentity.DirStorageBackend, Topology: "private_ext4_loop_per_incarnation",
		AllocationSHA256: a.Digest(), WriteEligibility: "held_independent_dir_custody_unavailable",
		HeadroomStatus: "configured_route_missing", GroupRunnerStatus: "configured_route_missing", CandidateBytes: a.AllocatedBytes, FreeFloorBytes: floorBytes}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		c, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		p, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		groups, err := indexGroups(p)
		if err != nil {
			return err
		}
		out.PolicyRevision = p.Revision
		g := groups.groups[a.GroupID]
		if _, known := c.Hosts[a.Host]; !known || !slices.Contains(c.Pools[a.GARMPoolID].Hosts, a.Host) ||
			g.ID == "" || !groups.hasHost(g.ID, a.Host) || groups.byPool[a.GARMPoolID] != g.ID ||
			!g.includesPool(a.RepositoryID, a.GARMPoolID) || !policyListsRepoPool(p, a.RepositoryID, a.GARMPoolID) {
			return nil
		}
		r, err := sqliteReservations(tx)
		if err != nil {
			return err
		}
		i, err := sqliteInventory(tx)
		if err != nil {
			return err
		}
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		total, err := sqliteAllocationsWithGrants(tx, c, r, i, released)
		if err != nil {
			return err
		}
		out.HostCharged = total.Hosts[a.Host]
		group, ok := groups.charged(g.ID, total)
		if !ok {
			return ErrDenied
		}
		out.GroupCharged, out.GroupLimit = group, g.Limit
		out.GroupRunnerStatus = "one_more_runner_fits_configured_group_limit"
		if !fitsBounded(group.Runners, 1, g.Limit.Runners) {
			out.GroupRunnerStatus = "configured_group_runner_limit_reached"
		}
		if id := groups.subdivision[a.GARMPoolID]; id != "" {
			used, ok := groups.charged(id, total)
			if !ok {
				return ErrDenied
			}
			if !fitsBounded(used.Runners, 1, groups.groups[id].Limit.Runners) {
				out.GroupRunnerStatus = "configured_group_runner_limit_reached"
			}
		}
		if _, existing := r[a.RequestKey]; existing {
			out.HeadroomStatus = "original_request_already_recorded"
			return nil
		}
		bindings, err := sqliteHostBindings(tx, c)
		if err != nil {
			return err
		}
		binding := bindings[a.Host]
		if binding.ServerVersion != "7.0.2" || binding.ServerKeyFingerprint != a.NativeServerKey ||
			binding.OriginFingerprint != a.NativeOrigin || binding.ScopeFingerprint != a.NativeScope {
			out.HeadroomStatus = "native_scope_unbound_or_mismatched"
			return nil
		}
		available, observed, ok := sample.Current(a, s.now())
		if !ok {
			out.HeadroomStatus = "missing_stale_or_mismatched_headroom"
			return nil
		}
		out.AvailableBytes, out.ObservedAt = &available, &observed
		out.HeadroomStatus = "insufficient_headroom"
		if meetsDirHeadroom(available, floorBytes, a.AllocatedBytes, out.HostCharged.Disk) {
			out.HeadroomStatus = "headroom_observed"
		}
		return nil
	})
	if err != nil {
		return GuardedDirAssessment{}, err
	}
	return out, nil
}

func policyListsRepoPool(p BrokerPolicy, repo, pool string) bool {
	for _, r := range p.Repositories {
		if r.ID == repo {
			return slices.ContainsFunc(r.Pools, func(entry BrokerPoolPolicy) bool { return entry.ID == pool })
		}
	}
	return false
}
