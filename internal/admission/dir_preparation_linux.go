package admission

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// DirPreparation is an independently charged, unregistered original. No
// workflow, guest or stock identity exists until an exact lane consumes it.
type DirPreparation struct {
	Prediction        string    `json:"prediction,omitempty"`
	ID                string    `json:"id"`
	Pool              string    `json:"pool"`
	Host              string    `json:"host"`
	Repository        string    `json:"repository"`
	GroupID           string    `json:"group_id"`
	State             string    `json:"state"`
	Profile           string    `json:"profile"`
	CancelUnconfirmed bool      `json:"cancel_unconfirmed,omitempty"`
	BackingDigest     string    `json:"backing_digest,omitempty"`
	RequestKey        string    `json:"request_key"`
	Controller        string    `json:"controller"`
	LineageID         string    `json:"lineage_id"`
	PublicKey         string    `json:"public_key"`
	Epoch             uint64    `json:"epoch"`
	Generation        uint64    `json:"generation"`
	Size              Resources `json:"size"`
	Sequence          int64     `json:"sequence"`
}

type DirPreparationReceipt struct {
	Row       DirPreparation `json:"row"`
	Digest    string         `json:"digest"`
	Signature string         `json:"signature"`
}

func (r DirPreparationReceipt) message() []byte {
	r.Signature = ""
	raw, _ := json.Marshal(r)
	return append([]byte("dir-preparation/v1\x00"), raw...)
}

func SignDirPreparation(row DirPreparation, digest string, key ed25519.PrivateKey) (DirPreparationReceipt, error) {
	if len(key) != ed25519.PrivateKeySize || hex.EncodeToString(key.Public().(ed25519.PublicKey)) != row.PublicKey || !nonZeroDigest(digest) || digest == row.BackingDigest || (row.State != "preparing" && row.State != "withdrawing") {
		return DirPreparationReceipt{}, ErrDenied
	}
	r := DirPreparationReceipt{Row: row, Digest: digest}
	r.Signature = hex.EncodeToString(ed25519.Sign(key, r.message()))
	return r, nil
}

func (r DirPreparationReceipt) verified(row DirPreparation) bool {
	key, _ := hex.DecodeString(row.PublicKey)
	sig, err := hex.DecodeString(r.Signature)
	return r.Row == row && r.Digest != row.BackingDigest && nonZeroDigest(r.Digest) && len(key) == ed25519.PublicKeySize && err == nil && ed25519.Verify(key, r.message(), sig)
}

var prepCatalog = observationCatalog{table: "dir_preparations", ddl: []string{
	`CREATE TABLE dir_preparations (
 id TEXT PRIMARY KEY NOT NULL, pool TEXT NOT NULL, request_key TEXT NOT NULL,
 state TEXT NOT NULL CHECK(state IN ('preparing','prepared','withdrawing','transferred','released')),
 seq INTEGER NOT NULL REFERENCES audit(sequence), payload BLOB NOT NULL, digest TEXT NOT NULL,
 backing_receipt BLOB, withdrawal_receipt BLOB
) STRICT`,
	`CREATE UNIQUE INDEX dir_preparation_pool ON dir_preparations(pool) WHERE state IN ('preparing','prepared','withdrawing')`,
	`CREATE UNIQUE INDEX dir_preparation_transfer ON dir_preparations(request_key) WHERE state='transferred'`,
	`CREATE TRIGGER dir_preparation_permanent BEFORE DELETE ON dir_preparations BEGIN SELECT RAISE(ABORT,'permanent preparation'); END`,
	`CREATE TRIGGER dir_preparation_transition BEFORE UPDATE ON dir_preparations WHEN NEW.id!=OLD.id OR NEW.pool!=OLD.pool OR NEW.request_key!=OLD.request_key OR NEW.seq<=OLD.seq OR NOT ((OLD.state='preparing' AND NEW.state IN ('prepared','withdrawing')) OR (OLD.state='prepared' AND NEW.state IN ('transferred','withdrawing')) OR (OLD.state='withdrawing' AND NEW.state='released')) BEGIN SELECT RAISE(ABORT,'invalid preparation transition'); END`,
}}

func readDirPreparations(tx *sql.Tx) ([]DirPreparation, error) {
	ok, err := prepCatalog.check(tx, false)
	if err != nil || !ok {
		return nil, err
	}
	rows, err := tx.Query("SELECT id,pool,request_key,state,seq,payload,digest,backing_receipt FROM dir_preparations WHERE state IN ('preparing','prepared','withdrawing') ORDER BY pool LIMIT 1001")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var result []DirPreparation
	for rows.Next() {
		var id, pool, request, state, digest string
		var seq int64
		var data, raw []byte
		var p DirPreparation
		if err := rows.Scan(&id, &pool, &request, &state, &seq, &data, &digest, &raw); err != nil {
			return nil, err
		}
		if !nativeAuditMatches(tx, seq, "dir_preparation_"+state, id) || len(result) >= 1000 || evidenceDigest(data) != digest || json.Unmarshal(data, &p) != nil || p.ID != id || p.Pool != pool || p.RequestKey != request || p.State != state || p.Sequence != seq || p.Size.Runners != 1 || p.Size.CPU <= 0 || p.Size.RAM <= 0 || p.Size.Disk <= 0 || !nonZeroDigest(p.ID) || !nonZeroDigest(p.PublicKey) || !p.validEvidence(raw) {
			return nil, ErrDenied
		}
		result = append(result, p)
	}
	return result, rows.Err()
}

func (p DirPreparation) validEvidence(raw []byte) bool {
	if p.CancelUnconfirmed && p.State != "withdrawing" {
		return false
	}
	if p.State == "preparing" || p.CancelUnconfirmed {
		return len(raw) == 0 && p.BackingDigest == ""
	}
	return validBacking(p, raw)
}

func (p DirPreparation) matches(act Tier1ActivationRecord, auth Tier1WriterAuthorityState, b Tier1BirthScope) bool {
	sc := b.Scope
	k := DirLaneIdentity{Controller: sc.Controller, GroupID: sc.GroupID, Host: sc.Host, Pool: sc.PoolID, Epoch: p.Epoch}
	return act.Spec.CanPrepareDirPool(p.Pool) && p.Pool == sc.PoolID && p.Host == sc.Host && p.Repository == sc.RepositoryID && p.GroupID == sc.GroupID && p.Controller == sc.Controller && p.Generation == auth.Generation && p.LineageID == act.Spec.LineageID && p.PublicKey == act.Spec.DirPreparationKeys[p.Pool] && p.Profile == b.SizeProfile && p.Size == b.Resources && p.Epoch != 0 && p.RequestKey == k.AllocationID()
}

func activePreparation(tx *sql.Tx, pool string) (DirPreparation, error) {
	rows, err := readDirPreparations(tx)
	if err != nil {
		return DirPreparation{}, err
	}
	for _, p := range rows {
		if p.Pool == pool {
			return p, nil
		}
	}
	return DirPreparation{}, nil
}

func (p DirPreparation) advance(tx *sql.Tx, state string, receipt *DirPreparationReceipt, now time.Time) error {
	seq, err := nativeAuditSequence(tx, "dir_preparation_"+state, p.ID, now)
	if err != nil {
		return err
	}
	prev := p.Sequence
	p.State, p.Sequence = state, seq
	var backing, withdrawal []byte
	if receipt != nil {
		if state == "prepared" {
			p.BackingDigest = receipt.Digest
			backing, _ = json.Marshal(receipt)
		} else {
			withdrawal, _ = json.Marshal(receipt)
		}
	}
	data, _ := json.Marshal(p)
	res, err := tx.Exec(`UPDATE dir_preparations SET seq=?,state=?,payload=?,digest=?,backing_receipt=COALESCE(?,backing_receipt),withdrawal_receipt=COALESCE(?,withdrawal_receipt) WHERE id=? AND seq=?`, seq, state, data, evidenceDigest(data), backing, withdrawal, p.ID, prev)
	if err != nil {
		return err
	}
	if n, e := res.RowsAffected(); e != nil || n != 1 {
		return ErrDenied
	}
	return nil
}

func (s *SQLiteStore) PlanDirPreparation(ctx context.Context, env Tier1WriterEnvelope, pool, withdrawID string, fence DirLanePlanFence) error {
	if env.Role != Tier1RoleAllocator || !env.RequireSequence || env.ExpectedSequence <= 0 {
		return ErrDenied
	}
	env.OpKind = "plan_dir_preparation"
	var lease *PredictionLease
	check := func() error {
		if lease != nil && (lease != s.prediction.Load() || !s.now().Before(lease.Until) || !s.now().Before(lease.Peak)) {
			return ErrBrokerConflict
		}
		if !s.now().Before(fence.Until) {
			return ErrBrokerConflict
		}
		return nil
	}
	_, _, _, err := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		b, ok := act.Spec.CommissionedBirthScope(pool)
		if !ok || !act.Spec.CanPrepareDirPool(pool) || check() != nil {
			return nil, ErrDenied
		}
		current, err := activePreparation(tx, pool)
		if err != nil {
			return nil, err
		}
		now := s.now()
		if withdrawID != "" {
			if current.ID != withdrawID || (current.State != "prepared" && current.State != "preparing") || !current.matches(act, auth, b) {
				return nil, ErrDenied
			}
			current.CancelUnconfirmed = current.State == "preparing"
			return nil, current.advance(tx, "withdrawing", nil, now)
		}
		if current.ID != "" || !b.matchesStock(fence.PendingOwnership) || !freshBirth(now, fence.PendingOwnership.ObservedAt()) {
			return nil, ErrDenied
		}
		// Recheck independently observed host and stock evidence at commit.
		samples := []time.Time{fence.PendingOwnership.ObservedAt()}
		if _, pending := act.Spec.PendingBirthScope(pool); pending {
			samples = append(samples, fence.PendingHost.ObservedAt())
		}
		for _, at := range samples {
			if expiry := at.Add(15 * time.Second); expiry.Before(fence.Until) {
				fence.Until = expiry
			}
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return nil, err
		}
		if candidate := s.predictionTarget(tx, &policy, fence.PreparationWorkflows, true); candidate != nil && candidate.Pool == pool {
			if candidate.Generation != auth.Generation {
				return nil, ErrDenied
			}
			lease = candidate
		}
		sc := b.Scope
		enabled := false
		for _, repo := range policy.Repositories {
			for _, target := range repo.Pools {
				if repo.ID == sc.RepositoryID && target.ID == pool && target.MinPrepared == 1 && target.WarmIdle == 0 {
					enabled = true
				}
			}
		}
		if !enabled {
			return nil, ErrDenied
		}
		if err := initDirLaneReservations(tx, true); err != nil {
			return nil, err
		}
		var last uint64
		var occupied bool
		if err := tx.QueryRow("SELECT COALESCE(max(epoch),0),COALESCE(max(state!='released'),0) FROM guarded_dir_lane_reservations WHERE pool=?", pool).Scan(&last, &occupied); err != nil || occupied {
			return nil, ErrDirLaneCapacityHeld
		}
		k := DirLaneIdentity{Controller: sc.Controller, GroupID: sc.GroupID, Host: sc.Host, Pool: pool, Epoch: last + 1}
		r := DirLaneReservation{Controller: k.Controller, GroupID: k.GroupID, Host: k.Host, Pool: pool, Epoch: k.Epoch, RepositoryNumericID: sc.RepositoryNumericID, RequestKey: k.AllocationID()}
		if _, pending := act.Spec.PendingBirthScope(pool); pending && !pendingBirthEvidence(b, r, fence, now) {
			return nil, ErrDenied
		}
		var size Resources
		if err := s.checkDirLaneCapacity(tx, act, auth, b.BirthClientLeaf, r, now, &size, b.SizeProfile, nil); err != nil {
			return nil, err
		}
		if size != b.Resources {
			return nil, ErrDenied
		}
		id := evidenceDigest([]byte(fmt.Sprintf("dir-preparation/v1/%s/%s/%d", act.Spec.LineageID, r.RequestKey, env.ExpectedSequence)))
		if lease != nil {
			id = lease.id()
		}
		seq, err := nativeAuditSequence(tx, "dir_preparation_preparing", id, now)
		if err != nil {
			return nil, err
		}
		p := DirPreparation{ID: id, Pool: pool, Host: k.Host, Repository: sc.RepositoryID, GroupID: k.GroupID, State: "preparing", Profile: b.SizeProfile, RequestKey: r.RequestKey, Controller: k.Controller, LineageID: act.Spec.LineageID, PublicKey: act.Spec.DirPreparationKeys[pool], Epoch: k.Epoch, Generation: auth.Generation, Size: size, Sequence: seq}
		if lease != nil {
			p.Prediction = lease.Approval
		}
		data, _ := json.Marshal(p)
		_, err = tx.Exec("INSERT INTO dir_preparations(id,pool,request_key,state,seq,payload,digest) VALUES(?,?,?,?,?,?,?)", id, pool, p.RequestKey, p.State, seq, data, evidenceDigest(data))
		return nil, err
	}, check)
	return err
}

func (s *SQLiteStore) preparationForPeer(tx *sql.Tx, peer, pool string) (DirPreparation, error) {
	act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	b, ok := act.Spec.CommissionedBirthScope(pool)
	if err != nil || !ok || !act.Spec.CanPrepareDirPool(pool) || b.BirthClientLeaf != peer || !tier1RoleAuthorized(act, Tier1RoleBirth, peer) {
		return DirPreparation{}, ErrDenied
	}
	p, err := activePreparation(tx, pool)
	if err != nil || p.ID != "" && !p.matches(act, auth, b) {
		return DirPreparation{}, ErrDenied
	}
	return p, nil
}
func (s *SQLiteStore) ReadDirPreparation(ctx context.Context, peer, pool string) (out DirPreparation, err error) {
	err = s.readTransaction(ctx, func(tx *sql.Tx) error { var e error; out, e = s.preparationForPeer(tx, peer, pool); return e })
	return
}

// A missing image or a timeout is never a withdrawal receipt. Only the exact
// signed transition for this preparation and writer generation can free it.
func (s *SQLiteStore) ReportDirPreparation(ctx context.Context, peer string, r DirPreparationReceipt) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		p, err := s.preparationForPeer(tx, peer, r.Row.Pool)
		if err != nil || !r.verified(r.Row) {
			return ErrDenied
		}
		var stored []byte
		next := "prepared"
		column := "backing_receipt"
		switch r.Row.State {
		case "preparing":
		case "withdrawing":
			next = "released"
			column = "withdrawal_receipt"
		default:
			return ErrDenied
		}
		if err := tx.QueryRow("SELECT "+column+" FROM dir_preparations WHERE id=? AND pool=?", r.Row.ID, r.Row.Pool).Scan(&stored); err != nil {
			return err
		}
		if len(stored) > 0 {
			data, _ := json.Marshal(r)
			if !bytes.Equal(data, stored) {
				return ErrDenied
			}
			return nil
		}
		if r.Row != p || p.ID == "" {
			return ErrDenied
		}
		return p.advance(tx, next, &r, s.now())
	})
}

func validBacking(p DirPreparation, raw []byte) bool {
	var receipt DirPreparationReceipt
	if json.Unmarshal(raw, &receipt) != nil || receipt.Digest != p.BackingDigest || receipt.Row.Sequence >= p.Sequence {
		return false
	}
	p.Sequence, p.State, p.BackingDigest = receipt.Row.Sequence, "preparing", ""
	return receipt.verified(p)
}
func lookupTransferredPreparation(tx *sql.Tx, row *DirLaneReservation) error {
	if ok, err := prepCatalog.check(tx, false); err != nil || !ok {
		return err
	}
	var data, raw []byte
	var digest string
	err := tx.QueryRow("SELECT payload,digest,backing_receipt FROM dir_preparations WHERE request_key=? AND state='transferred'", row.RequestKey).Scan(&data, &digest, &raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	var p DirPreparation
	if err != nil || json.Unmarshal(data, &p) != nil || evidenceDigest(data) != digest || p.RequestKey != row.RequestKey || p.State != "transferred" || p.Generation != row.Generation || !validBacking(p, raw) || !nativeAuditMatches(tx, p.Sequence, "dir_preparation_transferred", p.ID) {
		return ErrDenied
	}
	row.PreparationID, row.BackingDigest = p.ID, p.BackingDigest
	return nil
}
