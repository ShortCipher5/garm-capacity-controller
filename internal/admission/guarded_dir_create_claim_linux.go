//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const dirCreateClaimAudit = "dir_original_create_claim_issued"

type GuardedDirCreateClaim struct {
	RequestKey  string                          `json:"request_key"`
	NativeName  string                          `json:"native_name"`
	ParentClaim string                          `json:"parent_claim"`
	Authority   nativeidentity.DirWriteEnvelope `json:"authority"`
}

func dirOriginalCreateClaims(stock GuardedDirStockOrigin) (parent, create string) {
	parent = evidenceDigest([]byte("dir-stock-original/v2\x00" + stock.RequestKey + "\x00" + stock.AllocationSHA + "\x00" + stock.CommandDigest))
	create = evidenceDigest([]byte("dir-create-phase/v2\x00" + parent + "\x00" + stock.CreateSHA))
	return parent, create
}

// AuthorizeGuardedDirCreate re-attests the same immutable CREATE for the
// enrolled owner. The independent owner-write anchor decides whether its one
// physical attempt can still be spent.
func (s *SQLiteStore) AuthorizeGuardedDirCreate(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf, challenge string,
	ownerEpoch nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease, headroom nativeidentity.DirHeadroomEvidence,
	signer ed25519.PrivateKey) (GuardedDirCreateClaim, error) {
	var out GuardedDirCreateClaim
	if s == nil || !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() ||
		generation == 0 || !nonZeroDigest(ownerLeaf) || !nonZeroDigest(challenge) || len(signer) != ed25519.PrivateKeySize {
		return out, ErrGuardedDirLifecycle
	}
	ownerKey, storageKey := pin.keys()
	public := signer.Public().(ed25519.PublicKey)
	if public.Equal(ownerKey) || public.Equal(storageKey) {
		return out, ErrGuardedDirLifecycle
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		act, state, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || state.Generation != generation || state.GrantsPaused || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) {
			return ErrGuardedDirLifecycle
		}
		checkedAt := s.now()
		if err := guardedDirOwnerCurrent(tx, checkedAt, act, pin, ownerEpoch); err != nil {
			return err
		}
		request, err := guardedDirCharge(tx, pin, generation)
		if err != nil {
			return err
		}
		stock, err := readDirStockOrigin(tx, request.Key, pin)
		if err != nil || !nonZeroDigest(stock.CreateSHA) || !nonZeroDigest(stock.BootstrapSHA) {
			return ErrGuardedDirLifecycle
		}
		plan, err := executionPlanRecord(tx, request.Key)
		if err != nil {
			return err
		}
		if err := guardedDirCanCreate(tx, request, plan, stock.Authority, pin, headroom, checkedAt); err != nil {
			return err
		}
		var issued int
		if err := tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirCreateClaimAudit, request.Key).Scan(&issued); err != nil || issued > 1 {
			return ErrGuardedDirLifecycle
		}
		if issued == 0 {
			if err := sqliteAudit(tx, dirCreateClaimAudit, request.Key, checkedAt); err != nil {
				return err
			}
		}
		a, at := pin.Allocation, s.now().UTC()
		if at.Before(checkedAt) || !lease.SignedBy(storageKey) || !lease.MatchesChallenge(challenge) ||
			!lease.PermitsCreate(a, at) || !headroom.SameCustodyChallenge(lease) {
			return ErrGuardedDirLifecycle
		}
		if _, _, ok := headroom.Current(a, at); !ok {
			return ErrGuardedDirLifecycle
		}
		parent, create := dirOriginalCreateClaims(stock)
		statement := nativeidentity.DirWriteStatement{Version: nativeidentity.DirWriteVersion, StorageBackend: nativeidentity.DirStorageBackend,
			Phase: "create", OriginalSHA256: a.Digest(), ClaimSHA256: create, DispatchSHA256: stock.CreateSHA,
			HeadroomSHA256: headroom.Digest(), Challenge: challenge, ObservedAt: at, ExpiresAt: at.Add(5 * time.Second)}
		raw, err := json.Marshal(statement)
		if err != nil {
			return err
		}
		signature := ed25519.Sign(signer, append([]byte(nativeidentity.DirWriteSignatureDomain), raw...))
		out = GuardedDirCreateClaim{RequestKey: request.Key, NativeName: stock.Runner.Name, ParentClaim: parent,
			Authority: nativeidentity.DirWriteEnvelope{Statement: statement, Signature: hex.EncodeToString(signature)}}
		return nil
	})
	if err != nil {
		return GuardedDirCreateClaim{}, err
	}
	return out, nil
}

func guardedDirCanCreate(tx *sql.Tx, req Request, plan ExecutionPlan, authority StockProviderAuthority,
	pin GuardedDirRoute, headroom nativeidentity.DirHeadroomEvidence, now time.Time) error {
	cfg, ready, _, _, err := sqliteMetadata(tx)
	host, pool := cfg.Hosts[req.Host], cfg.Pools[req.Pool]
	if err != nil || !ready || !sqliteObservationsFresh(cfg, now) || !host.Healthy || host.Mode != "enabled" ||
		!slices.Contains(pool.Hosts, req.Host) {
		return ErrGuardedDirLifecycle
	}
	var closed bool
	if err := tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM guarded_dir_identity_events WHERE request_key=?
 UNION ALL SELECT 1 FROM releases WHERE request_key=?
 UNION ALL SELECT 1 FROM cancellations WHERE request_key=?)`, req.Key, req.Key, req.Key).Scan(&closed); err != nil || closed {
		return ErrGuardedDirLifecycle
	}
	res, err := sqliteReservations(tx)
	if err != nil {
		return err
	}
	inventory, err := sqliteInventory(tx)
	if err != nil {
		return err
	}
	released, err := sqliteReleasedKeys(tx)
	if err != nil {
		return err
	}
	allocated, err := sqliteAllocationsWithGrants(tx, cfg, res, inventory, released)
	if err != nil {
		return err
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	shared, err := readSharedAdmission(tx, policy, allocated)
	if err != nil || shared == nil || !shared.permitsCharge(req.Pool, req.Resources, 0, allocated.Pools[req.Pool].Runners) ||
		!shared.permitsGroup(req.Pool, req.Host, allocated, Resources{}) ||
		!shared.permitsExecution(req.Pool, plan.Execution, &authority) ||
		!fits(allocated.Global, Resources{}, cfg.Global) || !fits(allocated.Pools[req.Pool], Resources{}, pool.Budget) ||
		!fits(allocated.Hosts[req.Host], Resources{}, host.Budget) {
		return ErrGuardedDirLifecycle
	}
	available, _, current := headroom.Current(pin.Allocation, now)
	charged := allocated.Hosts[req.Host].Disk - req.Resources.Disk
	if !current || charged < 0 || !meetsDirHeadroom(available, pin.FreeFloor, pin.Allocation.AllocatedBytes, charged) {
		return ErrGuardedDirLifecycle
	}
	return nil
}

func recordStagedDirPreStart(tx *sql.Tx, pin GuardedDirRoute, req Request, report GuardedDirLifecycleReport) error {
	pre := report.PreStart
	if pre == nil || !pre.Valid() || pre.Allocation != pin.Allocation || report.Started != nil || report.Delete != nil ||
		report.Challenge != "" || len(report.OwnerProof) != 0 {
		return ErrGuardedDirLifecycle
	}
	stock, err := readDirStockOrigin(tx, req.Key, pin)
	if err != nil {
		return err
	}
	parent, create := dirOriginalCreateClaims(stock)
	var issued int
	if pre.NativeName != stock.Runner.Name || pre.ParentClaim != parent || pre.CreateClaim != create ||
		tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirCreateClaimAudit, req.Key).Scan(&issued) != nil || issued != 1 {
		return ErrGuardedDirLifecycle
	}
	if _, err := releaseRecord(tx, req.Key); !errors.Is(err, sql.ErrNoRows) {
		return ErrGuardedDirLifecycle
	}
	return dirEvent(tx, req.Key, "pre_start", pre)
}
