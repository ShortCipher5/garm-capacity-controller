//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const dirBootstrapRetainedAudit = "dir_original_bootstrap_retained"

const dirBootstrapResultsTable = `CREATE TABLE guarded_dir_bootstrap_results (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_charges(request_key),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64)
) STRICT`

func checkDirBootstrapResults(tx *sql.Tx, create bool) error {
	schema := [][2]string{
		{"guarded_dir_bootstrap_results", dirBootstrapResultsTable},
		{"dir_bootstrap_no_update", "CREATE TRIGGER dir_bootstrap_no_update BEFORE UPDATE ON guarded_dir_bootstrap_results BEGIN SELECT RAISE(ABORT,'dir bootstrap result immutable'); END"},
		{"dir_bootstrap_no_delete", "CREATE TRIGGER dir_bootstrap_no_delete BEFORE DELETE ON guarded_dir_bootstrap_results BEGIN SELECT RAISE(ABORT,'dir bootstrap result permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_bootstrap_results' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if create && count == 0 {
		for _, item := range schema {
			if _, err := tx.Exec(item[1]); err != nil {
				return err
			}
		}
	} else if count != len(schema) {
		return ErrGuardedDirLifecycle
	}
	for _, item := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_bootstrap_results'", item[0]).Scan(&exact) != nil || exact != item[1] {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

func guardedDirBootstrapOriginal(tx *sql.Tx, req Request, pin GuardedDirRoute) (nativeidentity.DirPreStart, string, string, error) {
	var pre nativeidentity.DirPreStart
	stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
	if err != nil || !nonZeroDigest(stock.CreateSHA) || !nonZeroDigest(stock.BootstrapSHA) {
		return pre, "", "", ErrGuardedDirLifecycle
	}
	parent, create := dirOriginalCreateClaims(stock)
	var issued int
	if readDirEvent(tx, req.Key, "pre_start", &pre) != nil || !pre.Valid() || pre.Allocation != pin.Allocation ||
		pre.NativeName != stock.Runner.Name || pre.ParentClaim != parent || pre.CreateClaim != create ||
		tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirBootstrapClaimAudit, req.Key).Scan(&issued) != nil || issued != 1 {
		return nativeidentity.DirPreStart{}, "", "", ErrGuardedDirLifecycle
	}
	claim, dispatch := dirBootstrapClaim(pre, stock)
	return pre, claim, dispatch, nil
}

func guardedDirStartClaim(tx *sql.Tx, req Request, pin GuardedDirRoute, pre nativeidentity.DirPreStart,
	stock GuardedDirStockOrigin, now time.Time) (string, string, error) {
	dispatch := nativeapi.GuardedDirStartDigest(pre.NativeName, stock.CreateBodySHA)
	if !nonZeroDigest(dispatch) || checkDirBootstrapResults(tx, false) != nil {
		return "", "", ErrGuardedDirLifecycle
	}
	var raw, digest string
	if tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_bootstrap_results WHERE request_key=?", req.Key).Scan(&raw, &digest) != nil ||
		evidenceDigest([]byte(raw)) != digest {
		return "", "", ErrGuardedDirLifecycle
	}
	bootstrapClaim, bootstrapDispatch := dirBootstrapClaim(pre, stock)
	owner, _ := pin.keys()
	if _, err := nativeidentity.VerifyDirBootstrapReceipt([]byte(raw), owner, pre, bootstrapClaim, bootstrapDispatch, now); err != nil {
		return "", "", err
	}
	claim := nativeidentity.DirStartClaim(pre, digest, dispatch)
	return claim, dispatch, nil
}

func recordStagedDirStarted(tx *sql.Tx, pin GuardedDirRoute, req Request, report GuardedDirLifecycleReport, now time.Time) error {
	original := report.Started
	if original == nil || !original.Valid() || original.PreStart.Allocation != pin.Allocation ||
		report.PreStart != nil || report.Delete != nil || report.Challenge != "" || len(report.OwnerProof) != 0 {
		return ErrGuardedDirLifecycle
	}
	var pre nativeidentity.DirPreStart
	if readDirEvent(tx, req.Key, "pre_start", &pre) != nil || pre != original.PreStart {
		return ErrGuardedDirLifecycle
	}
	stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
	if err != nil {
		return err
	}
	claim, _, err := guardedDirStartClaim(tx, req, pin, pre, stock, now)
	var issued int
	if err != nil || original.StartClaim != claim ||
		tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirStartClaimAudit, req.Key).Scan(&issued) != nil || issued != 1 {
		return ErrGuardedDirLifecycle
	}
	if _, err := releaseRecord(tx, req.Key); !errors.Is(err, sql.ErrNoRows) {
		return ErrGuardedDirLifecycle
	}
	return dirEvent(tx, req.Key, "started", original)
}

func (s *SQLiteStore) ActiveRecordGuardedDirBootstrap(ctx context.Context, env Tier1WriterEnvelope, pin GuardedDirRoute,
	epoch nativeidentity.OwnerEpochObservation, receipt json.RawMessage) (bool, int64, error) {
	if env.Role != Tier1RoleOwner || !pin.Valid() || !pin.Allocation.Staged() {
		return false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "record_guarded_dir_bootstrap"
	_, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !guardedDirRouteMatches(act, pin, env.CallerFingerprint, nil) ||
			guardedDirCheckOwner(tx, s.now(), act, pin, epoch, false) != nil {
			return nil, ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, auth.Generation)
		if err != nil || guardedDirBootstrapClosed(tx, req.Key) {
			return nil, ErrGuardedDirLifecycle
		}
		pre, claim, dispatch, err := guardedDirBootstrapOriginal(tx, req, pin)
		owner, _ := pin.keys()
		if err != nil {
			return nil, err
		}
		if _, err := nativeidentity.VerifyDirBootstrapReceipt(receipt, owner, pre, claim, dispatch, s.now()); err != nil {
			return nil, err
		}
		if err := checkDirBootstrapResults(tx, true); err != nil {
			return nil, err
		}
		result, err := tx.Exec("INSERT INTO guarded_dir_bootstrap_results VALUES(?,?,?) ON CONFLICT(request_key) DO NOTHING",
			req.Key, string(receipt), evidenceDigest(receipt))
		if err != nil {
			return nil, err
		}
		rows, err := result.RowsAffected()
		if err != nil {
			return nil, err
		}
		if rows == 0 {
			var raw string
			if tx.QueryRow("SELECT payload FROM guarded_dir_bootstrap_results WHERE request_key=?", req.Key).Scan(&raw) != nil || raw != string(receipt) {
				return nil, ErrGuardedDirLifecycle
			}
			return []byte("{}"), nil
		}
		return []byte("{}"), sqliteAudit(tx, dirBootstrapRetainedAudit, req.Key, s.now())
	})
	return replay, seq, err
}

// ReadActiveGuardedDirBootstrap replays only the positively retained original
// read-back. It cannot re-run the file batch or provide a START claim.
func (s *SQLiteStore) ReadActiveGuardedDirBootstrap(ctx context.Context, pin GuardedDirRoute, generation uint64,
	ownerLeaf, parentClaim, bootstrapClaim string) (json.RawMessage, error) {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() ||
		!nonZeroDigest(ownerLeaf) || !nonZeroDigest(parentClaim) || !nonZeroDigest(bootstrapClaim) {
		return nil, ErrGuardedDirLifecycle
	}
	var raw string
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) ||
			checkDirBootstrapResults(tx, false) != nil {
			return ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, generation)
		if err != nil {
			return err
		}
		pre, claim, dispatch, err := guardedDirBootstrapOriginal(tx, req, pin)
		if err != nil || parentClaim != pre.ParentClaim || bootstrapClaim != claim {
			return ErrGuardedDirLifecycle
		}
		var digest string
		if tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_bootstrap_results WHERE request_key=?", req.Key).Scan(&raw, &digest) != nil ||
			evidenceDigest([]byte(raw)) != digest {
			return ErrGuardedDirLifecycle
		}
		owner, _ := pin.keys()
		_, err = nativeidentity.VerifyDirBootstrapReceipt([]byte(raw), owner, pre, claim, dispatch, s.now())
		return err
	})
	if err != nil {
		return nil, err
	}
	return json.RawMessage(raw), nil
}
