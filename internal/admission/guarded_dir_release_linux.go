//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// GuardedDirReleaseEvidence is assembled inside the writer service. The
// expected checkpoint must come through its separately authenticated custody
// checkpoint query, never from either retirement envelope or request body.
type GuardedDirReleaseEvidence struct {
	Challenge string
	Owner     json.RawMessage
	Storage   json.RawMessage
	Current   writeranchor.Head
}

type dirReleaseRecord struct {
	Original   nativeidentity.DirIncarnation `json:"original"`
	Delete     DirDeleteRecord               `json:"delete"`
	Request    Request                       `json:"request"`
	Checkpoint writeranchor.Head             `json:"checkpoint"`
	ReleaseKey string                        `json:"release_key"`
	Owner      json.RawMessage               `json:"owner_receipt"`
	Storage    json.RawMessage               `json:"storage_receipt"`
}

const dirReleaseAudit = "released_guarded_dir_original"

func (s *SQLiteStore) ActiveReleaseGuardedDir(ctx context.Context, env Tier1WriterEnvelope, pin GuardedDirRoute,
	evidence GuardedDirReleaseEvidence) (Release, bool, int64, error) {
	if env.Role != Tier1RoleOwner || !pin.Valid() {
		return Release{}, false, 0, ErrGuardedDirLifecycle
	}
	env.OpKind = "release_guarded_dir_original"
	out, replay, seq, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		if !guardedDirRouteMatches(act, pin, env.CallerFingerprint, nil) {
			return nil, ErrGuardedDirLifecycle
		}
		req, err := guardedDirCharge(tx, pin, auth.Generation)
		if err != nil {
			return nil, ErrGuardedDirLifecycle
		}
		if pin.Allocation.Staged() {
			claim, err := readDirRetirementClaim(tx, req.Key, "delete")
			var record DirDeleteRecord
			var released bool
			if err != nil || readDirEvent(tx, req.Key, "delete", &record) != nil || claim.Claim != record.Claim ||
				tx.QueryRow("SELECT EXISTS(SELECT 1 FROM releases WHERE request_key=?)", req.Key).Scan(&released) != nil {
				return nil, ErrGuardedDirLifecycle
			}
			if !released {
				target, _, err := readDirDrainTarget(tx, pin, auth.Generation)
				if err != nil || claim.Target != target {
					return nil, ErrGuardedDirLifecycle
				}
			}
		}
		r, err := releaseGuardedDirTx(tx, req, pin, evidence, s.now)
		if err != nil {
			return nil, err
		}
		if exists, err := dirLaneTableExists(tx); err != nil {
			return nil, err
		} else if exists {
			if _, err := tx.Exec("UPDATE guarded_dir_lane_reservations SET state='released' WHERE state='consumed' AND request_key=? AND host=? AND pool=?", pin.Allocation.RequestKey, req.Host, req.Pool); err != nil {
				return nil, err
			}
			if err := returnLoan(tx, pin.Allocation.RequestKey, s.now()); err != nil {
				return nil, err
			}
		}
		return json.Marshal(r)
	})
	if err != nil {
		return Release{}, false, 0, err
	}
	var release Release
	if json.Unmarshal(out, &release) != nil || release.Request.Pool != pin.Allocation.GARMPoolID ||
		release.Request.Host != pin.Allocation.Host || !pin.Allocation.Staged() && release.Request.Key != pin.Allocation.RequestKey {
		return Release{}, false, 0, ErrUncertain
	}
	if pin.Allocation.Staged() {
		if err := s.readTransaction(ctx, func(tx *sql.Tx) error {
			req, err := guardedDirCharge(tx, pin, env.Generation)
			if err != nil || req != release.Request {
				return ErrGuardedDirLifecycle
			}
			return nil
		}); err != nil {
			return Release{}, false, 0, ErrUncertain
		}
	}
	return release, replay, seq, nil
}

func releaseGuardedDirTx(tx *sql.Tx, req Request, pin GuardedDirRoute, evidence GuardedDirReleaseEvidence, clock func() time.Time) (Release, error) {
	a := pin.Allocation
	if !pin.Valid() || !a.Staged() && req.Key != a.RequestKey || req.Host != a.Host || req.Pool != a.GARMPoolID || req.Resources.Runners != 1 {
		return Release{}, ErrGuardedDirLifecycle
	}
	cfg, ready, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return Release{}, err
	}
	if !ready || !sqliteObservationsFresh(cfg, clock()) {
		return Release{}, ErrReconciliation
	}
	var original nativeidentity.DirIncarnation
	var deleted DirDeleteRecord
	if readDirEvent(tx, req.Key, "started", &original) != nil || original.PreStart.Allocation != a ||
		readDirEvent(tx, req.Key, "delete", &deleted) != nil {
		return Release{}, ErrGuardedDirLifecycle
	}
	owner, storage := pin.keys()
	trust := nativeidentity.DirRetirementTrust{OwnerKey: owner, CustodianKey: storage, Challenge: evidence.Challenge,
		DeleteClaim: deleted.Claim, DeleteID: deleted.Operation, CheckpointSHA256: evidence.Current.CheckpointSHA256, CheckpointEpoch: evidence.Current.Epoch,
		PolicyGeneration: pin.PolicyGeneration, ExclusionPolicySHA: pin.ExclusionPolicySHA256}
	now := clock().UTC()
	proof, err := nativeidentity.VerifyDirRetirement(evidence.Owner, evidence.Storage, original, trust, now)
	if err != nil {
		return Release{}, ErrGuardedDirLifecycle
	}
	execution, err := nativeidentity.VerifyDirProcessRetirement(evidence.Owner, original, trust, now)
	if err != nil || execution.TerminalRecord != deleted.ProcessRecord {
		return Release{}, ErrGuardedDirLifecycle
	}
	if r, err := releaseRecord(tx, req.Key); err == nil {
		var recorded dirReleaseRecord
		var audit int
		if readDirEvent(tx, req.Key, "release", &recorded) != nil || recorded.Original != original || recorded.Delete.Claim != deleted.Claim || recorded.Delete.Operation != deleted.Operation || recorded.Delete.ProcessRecord != deleted.ProcessRecord ||
			!bytes.Equal(recorded.Delete.RetainedProcess, deleted.RetainedProcess) ||
			recorded.ReleaseKey != proof.ReleaseKey() || r.Request != req || recorded.Request != req ||
			tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirReleaseAudit, req.Key).Scan(&audit) != nil || audit != 1 {
			return Release{}, ErrGuardedDirLifecycle
		}
		raw, err := json.Marshal(recorded)
		if err != nil || r.AbsenceDigest != evidenceDigest(raw) {
			return Release{}, ErrGuardedDirLifecycle
		}
		return r, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return Release{}, err
	}
	var blocked bool
	if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM inventory WHERE reservation_key=?
 UNION ALL SELECT 1 FROM cancellations WHERE request_key=?)`, req.Key, req.Key).Scan(&blocked) != nil || blocked {
		return Release{}, ErrGuardedDirLifecycle
	}
	record := dirReleaseRecord{Original: original, Delete: deleted, Request: req,
		Checkpoint: evidence.Current, ReleaseKey: proof.ReleaseKey(), Owner: evidence.Owner, Storage: evidence.Storage}
	raw, err := json.Marshal(record)
	at := clock().UTC()
	if err != nil || len(raw) > 16384 || at.Before(now) || !proof.Matches(original, at) || !sqliteObservationsFresh(cfg, at) {
		return Release{}, ErrGuardedDirLifecycle
	}
	digest := evidenceDigest(raw)
	r := req.Resources
	if _, err := tx.Exec(`INSERT INTO releases(request_key,pool,host,cpu,ram,disk,runners,absence_digest,record,released_at)
 VALUES(?,?,?,?,?,?,?,?,?,?)`, req.Key, req.Pool, req.Host, r.CPU, r.RAM, r.Disk, r.Runners, digest, raw, at.Format(time.RFC3339Nano)); err != nil {
		return Release{}, err
	}
	if err := dirEvent(tx, req.Key, "release", record); err != nil {
		return Release{}, err
	}
	if err := sqliteAudit(tx, dirReleaseAudit, req.Key, at); err != nil {
		return Release{}, err
	}
	return Release{Request: req, AbsenceDigest: digest, ReleasedAt: at}, nil
}
