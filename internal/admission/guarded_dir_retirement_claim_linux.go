//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type GuardedDirDrainTarget struct {
	Original    nativeidentity.DirIncarnation `json:"original"`
	RunnerID    int64                         `json:"runner_id"`
	Job         cihealth.JobKey               `json:"job"`
	CompletedAt time.Time                     `json:"completed_at"`
}

type GuardedDirRetirementPhase struct {
	Target        GuardedDirDrainTarget `json:"target"`
	Phase         string                `json:"phase"`
	IntakeFence   string                `json:"intake_fence"`
	StopOperation string                `json:"stop_operation,omitempty"`
	NamespaceExit string                `json:"namespace_exit,omitempty"`
}

type dirRetirementClaimRecord struct {
	GuardedDirRetirementPhase
	Claim    string `json:"claim"`
	Dispatch string `json:"dispatch"`
}

func readDirDrainTarget(tx *sql.Tx, pin GuardedDirRoute, gen uint64) (GuardedDirDrainTarget, Request, error) {
	var out GuardedDirDrainTarget
	job, err := dirJobTarget(tx, pin, gen)
	if err != nil {
		return out, Request{}, err
	}
	req, err := guardedDirCharge(tx, pin, gen)
	if err != nil || readDirEvent(tx, req.Key, "started", &out.Original) != nil {
		return out, Request{}, ErrGuardedDirLifecycle
	}
	if _, err := releaseRecord(tx, req.Key); !errors.Is(err, sql.ErrNoRows) {
		return out, Request{}, ErrGuardedDirLifecycle
	}
	startClaimAt, err := guardedDirJobStartClaimAt(tx, req.Key)
	if err != nil {
		return out, Request{}, err
	}
	var done, assigned, conflict guardedDirJobFact
	assignedOK, assignedErr := readDirJob(tx, req.Key, "assigned", &assigned)
	doneOK, doneErr := readDirJob(tx, req.Key, "completed", &done)
	conflicted, conflictErr := readDirJob(tx, req.Key, "conflict", &conflict)
	if assignedErr != nil || doneErr != nil || conflictErr != nil || !assignedOK || !doneOK || conflicted ||
		assigned.OriginalSHA != job.OriginalSHA || done.OriginalSHA != job.OriginalSHA ||
		assigned.Job != done.Job || assigned.RunnerID != job.RunnerID || done.RunnerID != job.RunnerID ||
		!assigned.StartedAt.Equal(done.StartedAt) || assigned.StartedAt.Before(startClaimAt) ||
		assigned.ObservedAt.Before(assigned.StartedAt) || done.CompletedAt.IsZero() ||
		done.CompletedAt.Before(done.StartedAt) || done.ObservedAt.Before(done.CompletedAt) {
		return out, Request{}, ErrGuardedDirLifecycle
	}
	out.RunnerID, out.Job, out.CompletedAt = done.RunnerID, done.Job, done.CompletedAt
	return out, req, nil
}

func (s *SQLiteStore) ReadActiveGuardedDirDrainTarget(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf string) (GuardedDirDrainTarget, error) {
	var out GuardedDirDrainTarget
	if !s.ActiveTier1WriterBound() || !pin.Valid() || !pin.Allocation.Staged() || !nonZeroDigest(ownerLeaf) {
		return out, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) {
			return ErrGuardedDirLifecycle
		}
		out, _, err = readDirDrainTarget(tx, pin, generation)
		return err
	})
	return out, err
}

const dirRetirementClaims = `CREATE TABLE guarded_dir_retirement_claims (
 request_key TEXT NOT NULL REFERENCES guarded_dir_charges(request_key),
 phase TEXT NOT NULL CHECK(phase IN ('stop','delete')),
 payload TEXT NOT NULL,
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64),
 PRIMARY KEY(request_key,phase)
) STRICT`

func dirRetirementSchema(tx *sql.Tx) error {
	schema := [][2]string{
		{"guarded_dir_retirement_claims", dirRetirementClaims},
		{"dir_retirement_claim_no_update", "CREATE TRIGGER dir_retirement_claim_no_update BEFORE UPDATE ON guarded_dir_retirement_claims BEGIN SELECT RAISE(ABORT,'dir retirement claim immutable'); END"},
		{"dir_retirement_claim_no_delete", "CREATE TRIGGER dir_retirement_claim_no_delete BEFORE DELETE ON guarded_dir_retirement_claims BEGIN SELECT RAISE(ABORT,'dir retirement claim permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_retirement_claims' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		for _, row := range schema {
			if _, err := tx.Exec(row[1]); err != nil {
				return err
			}
		}
	} else if count != len(schema) {
		return ErrGuardedDirLifecycle
	}
	for _, row := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_retirement_claims'", row[0]).Scan(&exact) != nil ||
			exact != row[1] {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

func readDirRetirementClaim(tx *sql.Tx, key, phase string) (dirRetirementClaimRecord, error) {
	var out dirRetirementClaimRecord
	var raw, digest string
	if err := tx.QueryRow("SELECT payload,payload_sha FROM guarded_dir_retirement_claims WHERE request_key=? AND phase=?", key, phase).
		Scan(&raw, &digest); err != nil {
		return out, err
	}
	if json.Unmarshal([]byte(raw), &out) != nil || out.Phase != phase || !nonZeroDigest(out.Claim) || !nonZeroDigest(out.Dispatch) ||
		evidenceDigest([]byte(raw)) != digest {
		return dirRetirementClaimRecord{}, ErrGuardedDirLifecycle
	}
	canonical, err := json.Marshal(out)
	if err != nil || string(canonical) != raw {
		return dirRetirementClaimRecord{}, ErrGuardedDirLifecycle
	}
	return out, nil
}

// AuthorizeGuardedDirRetirement signs only a phase with the writer's exact job
// facts and an independently observed closed-intake fence. Installed callers
// must acquire that fence from the enforcer rather than from request JSON.
func (s *SQLiteStore) AuthorizeGuardedDirRetirement(ctx context.Context, pin GuardedDirRoute, generation uint64, ownerLeaf, challenge string,
	in GuardedDirRetirementPhase, epoch nativeidentity.OwnerEpochObservation, signer ed25519.PrivateKey) (GuardedDirPhaseClaim, error) {
	var out GuardedDirPhaseClaim
	if !s.ActiveTier1WriterBound() || !pin.Valid() || !pin.Allocation.Staged() || !nonZeroDigest(ownerLeaf) ||
		!nonZeroDigest(challenge) || !nonZeroDigest(in.IntakeFence) || len(signer) != ed25519.PrivateKeySize {
		return out, ErrGuardedDirLifecycle
	}
	owner, storage := pin.keys()
	pub := signer.Public().(ed25519.PublicKey)
	if pub.Equal(owner) || pub.Equal(storage) {
		return out, ErrGuardedDirLifecycle
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, ownerLeaf, nil) ||
			guardedDirCheckOwner(tx, s.now(), act, pin, epoch, false) != nil || dirRetirementSchema(tx) != nil {
			return ErrGuardedDirLifecycle
		}
		target, req, err := readDirDrainTarget(tx, pin, generation)
		if err != nil || target != in.Target {
			return ErrGuardedDirLifecycle
		}
		if readDirEvent(tx, req.Key, "delete", new(DirDeleteRecord)) == nil {
			return ErrGuardedDirLifecycle
		}
		original := target.Original
		stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
		if err != nil {
			return err
		}
		dispatch := nativeapi.GuardedDirRetirementDigest(original.PreStart.NativeName, stock.CreateBodySHA, in.Phase)
		if !nonZeroDigest(dispatch) {
			return ErrGuardedDirLifecycle
		}
		switch in.Phase {
		case "stop":
			if in.StopOperation != "" || in.NamespaceExit != "" {
				return ErrGuardedDirLifecycle
			}
		case "delete":
			stop, err := readDirRetirementClaim(tx, req.Key, "stop")
			if err != nil || stop.Target != target || stop.IntakeFence != in.IntakeFence ||
				in.NamespaceExit == "" || in.NamespaceExit != nativeidentity.DirNamespaceExitCommitment(original, in.StopOperation) {
				return ErrGuardedDirLifecycle
			}
		default:
			return ErrGuardedDirLifecycle
		}
		claimBytes, err := json.Marshal([]any{in, dispatch})
		if err != nil {
			return err
		}
		claim := evidenceDigest(append([]byte("dir-retirement-phase/v1\x00"), claimBytes...))
		record := dirRetirementClaimRecord{GuardedDirRetirementPhase: in, Claim: claim, Dispatch: dispatch}
		existing, err := readDirRetirementClaim(tx, req.Key, in.Phase)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			raw, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if _, err := tx.Exec("INSERT INTO guarded_dir_retirement_claims VALUES(?,?,?,?)", req.Key, in.Phase, string(raw), evidenceDigest(raw)); err != nil {
				return err
			}
			if err := sqliteAudit(tx, "dir_original_"+in.Phase+"_claim_issued", req.Key, s.now()); err != nil {
				return err
			}
		case err != nil || existing != record:
			return ErrGuardedDirLifecycle
		}
		at := s.now().UTC()
		statement := nativeidentity.DirWriteStatement{Version: nativeidentity.DirWriteVersion, StorageBackend: nativeidentity.DirStorageBackend,
			Phase: in.Phase, OriginalSHA256: original.Digest(), ClaimSHA256: claim, DispatchSHA256: dispatch,
			JobFenceSHA256: in.IntakeFence, NamespaceExit: in.NamespaceExit, Challenge: challenge, ObservedAt: at, ExpiresAt: at.Add(5 * time.Second)}
		raw, err := json.Marshal(statement)
		if err != nil {
			return err
		}
		sig := ed25519.Sign(signer, append([]byte(nativeidentity.DirWriteSignatureDomain), raw...))
		out = GuardedDirPhaseClaim{RequestKey: req.Key, NativeName: original.PreStart.NativeName, ParentClaim: original.PreStart.ParentClaim,
			Authority: nativeidentity.DirWriteEnvelope{Statement: statement, Signature: hex.EncodeToString(sig)}}
		return nil
	})
	if err != nil {
		return GuardedDirPhaseClaim{}, err
	}
	return out, nil
}
