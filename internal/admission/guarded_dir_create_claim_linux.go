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
const dirBootstrapClaimAudit = "dir_original_bootstrap_claim_issued"
const dirStartClaimAudit = "dir_original_start_claim_issued"

type GuardedDirPhaseClaim struct {
	RequestKey  string                          `json:"request_key"`
	NativeName  string                          `json:"native_name"`
	ParentClaim string                          `json:"parent_claim"`
	Authority   nativeidentity.DirWriteEnvelope `json:"authority"`
}

// ReadActiveGuardedDirPreStart returns only a retained result from the exact
// issued CREATE. It never consults Incus by name to reconstruct a result.
func (s *SQLiteStore) ReadActiveGuardedDirPreStart(ctx context.Context, pin GuardedDirRoute, generation uint64,
	ownerLeaf, parent, claim string) (nativeidentity.DirPreStart, error) {
	var out nativeidentity.DirPreStart
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() ||
		!nonZeroDigest(ownerLeaf) || !nonZeroDigest(parent) || !nonZeroDigest(claim) {
		return out, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) {
			return ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, generation)
		if err != nil {
			return err
		}
		stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
		if err != nil || !nonZeroDigest(stock.CreateSHA) {
			return ErrGuardedDirLifecycle
		}
		expectedParent, expectedClaim := dirOriginalCreateClaims(stock)
		if parent != expectedParent || claim != expectedClaim || readDirEvent(tx, req.Key, "pre_start", &out) != nil ||
			!out.Valid() || out.Allocation != pin.Allocation || out.NativeName != stock.Runner.Name ||
			out.ParentClaim != parent || out.CreateClaim != claim {
			return ErrGuardedDirLifecycle
		}
		return nil
	})
	if err != nil {
		return nativeidentity.DirPreStart{}, err
	}
	return out, nil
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
	signer ed25519.PrivateKey) (GuardedDirPhaseClaim, error) {
	return s.authorizeGuardedDirStoppedPhase(ctx, pin, generation, ownerLeaf, challenge, ownerEpoch, lease, headroom, signer, nil, "create")
}

// AuthorizeGuardedDirBootstrap requires both the retained CREATE result and a
// fresh independent lease for that exact stopped root.
func (s *SQLiteStore) AuthorizeGuardedDirBootstrap(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf, challenge string,
	ownerEpoch nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease, signer ed25519.PrivateKey,
	pre nativeidentity.DirPreStart) (GuardedDirPhaseClaim, error) {
	return s.authorizeGuardedDirStoppedPhase(ctx, pin, generation, ownerLeaf, challenge, ownerEpoch, lease, nativeidentity.DirHeadroomEvidence{}, signer, &pre, "bootstrap")
}

func (s *SQLiteStore) AuthorizeGuardedDirStart(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf, challenge string,
	ownerEpoch nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease, headroom nativeidentity.DirHeadroomEvidence,
	signer ed25519.PrivateKey, pre nativeidentity.DirPreStart) (GuardedDirPhaseClaim, error) {
	return s.authorizeGuardedDirStoppedPhase(ctx, pin, generation, ownerLeaf, challenge, ownerEpoch, lease, headroom, signer, &pre, "start")
}

func (s *SQLiteStore) authorizeGuardedDirStoppedPhase(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf, challenge string,
	ownerEpoch nativeidentity.OwnerEpochObservation, lease nativeidentity.DirCustodyLease, headroom nativeidentity.DirHeadroomEvidence,
	signer ed25519.PrivateKey, pre *nativeidentity.DirPreStart, phase string) (GuardedDirPhaseClaim, error) {
	var out GuardedDirPhaseClaim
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
		stock, err := readDirStockOrigin(tx, request.Key, pin.Allocation)
		if err != nil || !nonZeroDigest(stock.CreateSHA) || !nonZeroDigest(stock.BootstrapSHA) {
			return ErrGuardedDirLifecycle
		}
		a := pin.Allocation
		parent, create := dirOriginalCreateClaims(stock)
		kind, original, claim, dispatch := dirCreateClaimAudit, a.Digest(), create, stock.CreateSHA
		if pre == nil {
			plan, err := executionPlanRecord(tx, request.Key)
			if err != nil {
				return err
			}
			if err := s.guardedDirCanAllocate(tx, request, plan, stock.Authority, pin, headroom, checkedAt, true); err != nil {
				return err
			}
		} else {
			var retained nativeidentity.DirPreStart
			if !pre.Valid() || pre.Allocation != a || pre.NativeName != stock.Runner.Name || pre.ParentClaim != parent ||
				pre.CreateClaim != create || readDirEvent(tx, request.Key, "pre_start", &retained) != nil || retained != *pre ||
				guardedDirBootstrapClosed(tx, request.Key) {
				return ErrGuardedDirLifecycle
			}
			original = pre.Digest()
			if phase == "start" {
				kind = dirStartClaimAudit
				claim, dispatch, err = guardedDirStartClaim(tx, request, pin, *pre, stock, checkedAt)
				if err != nil {
					return err
				}
				plan, err := executionPlanRecord(tx, request.Key)
				if err != nil {
					return err
				}
				if err := s.guardedDirCanAllocate(tx, request, plan, stock.Authority, pin, headroom, checkedAt, false); err != nil {
					return err
				}
			} else {
				var hasResult bool
				if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE request_key=? AND kind=?)", request.Key,
					dirBootstrapRetainedAudit).Scan(&hasResult) != nil || hasResult {
					return ErrGuardedDirLifecycle
				}
				kind = dirBootstrapClaimAudit
				claim, dispatch = dirBootstrapClaim(*pre, stock)
			}
		}
		var issued int
		if err := tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", kind, request.Key).Scan(&issued); err != nil || issued > 1 {
			return ErrGuardedDirLifecycle
		}
		if issued == 0 {
			if err := sqliteAudit(tx, kind, request.Key, checkedAt); err != nil {
				return err
			}
		}
		at := s.now().UTC()
		if at.Before(checkedAt) || !lease.SignedBy(storageKey) || !lease.MatchesChallenge(challenge) {
			return ErrGuardedDirLifecycle
		}
		if pre == nil {
			if _, _, ok := headroom.Current(a, at); !ok || !lease.PermitsCreate(a, at) || !headroom.SameCustodyChallenge(lease) {
				return ErrGuardedDirLifecycle
			}
		} else {
			if !lease.PermitsStart(*pre, at) {
				return ErrGuardedDirLifecycle
			}
			if phase == "start" {
				if _, _, ok := headroom.Current(a, at); !ok || !headroom.SameCustodyChallenge(lease) {
					return ErrGuardedDirLifecycle
				}
			}
			// The signed START or bootstrap dispatch binds the original root;
			// their existing owner verifier does not consume a headroom digest.
			headroom = nativeidentity.DirHeadroomEvidence{}
		}
		statement := nativeidentity.DirWriteStatement{Version: nativeidentity.DirWriteVersion, StorageBackend: nativeidentity.DirStorageBackend,
			Phase: phase, OriginalSHA256: original, ClaimSHA256: claim, DispatchSHA256: dispatch,
			HeadroomSHA256: headroom.Digest(), Challenge: challenge, ObservedAt: at, ExpiresAt: at.Add(5 * time.Second)}
		raw, err := json.Marshal(statement)
		if err != nil {
			return err
		}
		signature := ed25519.Sign(signer, append([]byte(nativeidentity.DirWriteSignatureDomain), raw...))
		out = GuardedDirPhaseClaim{RequestKey: request.Key, NativeName: stock.Runner.Name, ParentClaim: parent,
			Authority: nativeidentity.DirWriteEnvelope{Statement: statement, Signature: hex.EncodeToString(signature)}}
		return nil
	})
	if err != nil {
		return GuardedDirPhaseClaim{}, err
	}
	return out, nil
}

func dirBootstrapClaim(pre nativeidentity.DirPreStart, stock GuardedDirStockOrigin) (claim, dispatch string) {
	dispatch = nativeidentity.DirBootstrapDispatch(pre, stock.BootstrapSHA)
	claim = nativeidentity.DirBootstrapClaim(pre, dispatch)
	return claim, dispatch
}

func guardedDirBootstrapClosed(tx *sql.Tx, key string) bool {
	var closed bool
	err := tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM guarded_dir_identity_events WHERE request_key=? AND event IN ('started','delete','release')
 UNION ALL SELECT 1 FROM releases WHERE request_key=?
 UNION ALL SELECT 1 FROM cancellations WHERE request_key=?)`, key, key, key).Scan(&closed)
	return err != nil || closed
}

func (s *SQLiteStore) guardedDirCanAllocate(tx *sql.Tx, req Request, plan ExecutionPlan, authority StockProviderAuthority,
	pin GuardedDirRoute, headroom nativeidentity.DirHeadroomEvidence, now time.Time, create bool) error {
	cfg, ready, _, _, err := sqliteMetadata(tx)
	host, pool := cfg.Hosts[req.Host], cfg.Pools[req.Pool]
	if err != nil || !ready || !sqliteObservationsFresh(cfg, now) || !host.Healthy || host.Mode != "enabled" ||
		!slices.Contains(pool.Hosts, req.Host) {
		return ErrGuardedDirLifecycle
	}
	var closed bool
	if err := tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM guarded_dir_identity_events WHERE request_key=? AND (event!='pre_start' OR ?)
 UNION ALL SELECT 1 FROM releases WHERE request_key=?
 UNION ALL SELECT 1 FROM cancellations WHERE request_key=?)`, req.Key, create, req.Key, req.Key).Scan(&closed); err != nil || closed {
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
	shared, err := s.readSharedAdmission(tx, policy, allocated)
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
	stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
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
