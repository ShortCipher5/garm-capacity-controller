//go:build linux

package writeranchor

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// Separate from the v1 exact-next checkpoint store. A phase must hold
// before its terminal checkpoint is knowable; an old caller must not
// get an ordinary checkpoint API over a live phase database.
const activePhaseAppID = 0x47575031
const activePhaseCatalogSHA256 = "eb3dbd3bab6cc2fe810c6dba02305818b7eb644c72558aa23bda1b209b016892"
const activePhaseCatalogCount = 15

const activePhaseSchema = `
CREATE TABLE phase_binding(id INTEGER PRIMARY KEY CHECK(id=1),authority TEXT NOT NULL,scope TEXT NOT NULL,lineage TEXT NOT NULL,writer_key BLOB NOT NULL CHECK(length(writer_key)=32),writer_generation INTEGER NOT NULL CHECK(writer_generation BETWEEN 1 AND 9007199254740991),genesis TEXT NOT NULL CHECK(length(genesis)=64)) STRICT;
CREATE TRIGGER phase_binding_update BEFORE UPDATE ON phase_binding BEGIN SELECT RAISE(ABORT,'immutable phase scope'); END;
CREATE TRIGGER phase_binding_insert BEFORE INSERT ON phase_binding WHEN EXISTS(SELECT 1 FROM phase_binding) BEGIN SELECT RAISE(ABORT,'immutable phase scope'); END;
CREATE TRIGGER phase_binding_delete BEFORE DELETE ON phase_binding BEGIN SELECT RAISE(ABORT,'immutable phase scope'); END;
CREATE TABLE phase_head(id INTEGER PRIMARY KEY CHECK(id=1),epoch INTEGER NOT NULL CHECK(epoch BETWEEN 1 AND 9007199254740991),digest TEXT NOT NULL CHECK(length(digest)=64)) STRICT;
CREATE TRIGGER phase_head_update BEFORE UPDATE ON phase_head WHEN new.id!=old.id OR new.epoch!=old.epoch+1 OR new.digest=old.digest BEGIN SELECT RAISE(ABORT,'forward phase advance required'); END;
CREATE TRIGGER phase_head_insert BEFORE INSERT ON phase_head WHEN EXISTS(SELECT 1 FROM phase_head) BEGIN SELECT RAISE(ABORT,'phase head already initialized'); END;
CREATE TRIGGER phase_head_delete BEFORE DELETE ON phase_head BEGIN SELECT RAISE(ABORT,'immutable phase head'); END;
CREATE TABLE active_phases(next_epoch INTEGER PRIMARY KEY CHECK(next_epoch BETWEEN 2 AND 9007199254740991),operation_id TEXT NOT NULL UNIQUE CHECK(length(operation_id)=64),kind TEXT NOT NULL CHECK(kind IN ('ledger-transition','owner-claim','owner-outcome','exact-release')),command_digest TEXT NOT NULL CHECK(length(command_digest)=64),before_digest TEXT NOT NULL CHECK(length(before_digest)=64),reserve_signature BLOB NOT NULL CHECK(length(reserve_signature)=64),next_digest TEXT CHECK(length(next_digest)=64 AND next_digest!=before_digest),completion_signature BLOB CHECK(length(completion_signature)=64),CHECK((next_digest IS NULL)=(completion_signature IS NULL))) STRICT;
CREATE UNIQUE INDEX phase_one_hold ON active_phases((1)) WHERE next_digest IS NULL;
CREATE UNIQUE INDEX phase_no_reused_destination ON active_phases(next_digest) WHERE next_digest IS NOT NULL;
CREATE TRIGGER active_phase_insert BEFORE INSERT ON active_phases WHEN new.next_digest IS NOT NULL OR EXISTS(SELECT 1 FROM active_phases WHERE next_epoch=new.next_epoch OR operation_id=new.operation_id) BEGIN SELECT RAISE(ABORT,'one original phase reservation required'); END;
CREATE TRIGGER active_phase_update BEFORE UPDATE ON active_phases WHEN old.next_digest IS NOT NULL OR new.next_digest IS NULL OR new.next_digest=(SELECT genesis FROM phase_binding WHERE id=1) OR new.next_epoch!=old.next_epoch OR new.operation_id!=old.operation_id OR new.kind!=old.kind OR new.command_digest!=old.command_digest OR new.before_digest!=old.before_digest OR new.reserve_signature!=old.reserve_signature BEGIN SELECT RAISE(ABORT,'same held phase required'); END;
CREATE TRIGGER active_phase_delete BEFORE DELETE ON active_phases BEGIN SELECT RAISE(ABORT,'cannot delete phase'); END;
PRAGMA application_id=1196904497;
PRAGMA user_version=1;
`

// ActivePhaseStore requires real independently administered durable disk
// outside the writer/owner backup roots. No route/CLI opens it yet. Restoring
// this store with the active ledger destroys the independent custody premise.
type ActivePhaseStore struct {
	base    *Store // shares private file, local journal and context primitives only
	binding ActivePhaseBinding
}

// activePhaseWritableFS refuses a directly memory-backed filesystem in
// just this new writable profile. Filesystem type is not proof of reliable
// or separately administered storage (e.g. an overlay may hide its backing).
func activePhaseWritableFS(path string) bool {
	var fs unix.Statfs_t
	return unix.Statfs(path, &fs) == nil && uint32(fs.Type) != unix.TMPFS_MAGIC
}

// InitializeActivePhases is strictly fresh-use. Never recreate missing or
// uncertain custody as a recovery action, or copy pins from a restored writer.
func InitializeActivePhases(ctx context.Context, path string, b ActivePhaseBinding, genesis Head) error {
	if !b.valid() || !genesis.valid() || genesis.Epoch != 1 || genesis.CheckpointSHA256 != b.GenesisSHA256 || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path || path == "/" || !sidecars(path, false) {
		return ErrUnavailable
	}
	parent := filepath.Dir(path)
	if _, ok := private(parent, true); !ok || !localFS(parent) || !activePhaseWritableFS(parent) {
		return ErrUnavailable
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	if !alive() {
		return ErrUnavailable
	}
	dir, err := os.Open(parent)
	if err != nil {
		return ErrUnavailable
	}
	defer dir.Close()
	var heldFS unix.Statfs_t
	if unix.Fstatfs(int(dir.Fd()), &heldFS) != nil || uint32(heldFS.Type) == unix.TMPFS_MAGIC {
		return ErrUnavailable
	}
	fd, err := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if err != nil {
		return ErrUnavailable
	}
	if syscall.Close(fd) != nil {
		return ErrUncertain
	}
	base, err := open(path, b.Custodian, true)
	if err != nil {
		return ErrUncertain
	}
	defer base.Close()
	if heldParent, err := dir.Stat(); err != nil || !os.SameFile(heldParent, base.parent) || !activePhaseWritableFS(base.path) {
		return ErrUncertain
	}
	tx, err := base.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrUncertain
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, activePhaseSchema); err != nil {
		return ErrUncertain
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO phase_binding VALUES(1,?,?,?,?,?,?)",
		b.Custodian.Authority, b.Custodian.Scope, b.Custodian.Lineage, b.WriterPublicKey[:], b.WriterGeneration, genesis.CheckpointSHA256); err != nil {
		return ErrUncertain
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO phase_head VALUES(1,1,?)", genesis.CheckpointSHA256); err != nil ||
		!activePhaseCatalog(ctx, tx) || !base.current() || !alive() {
		return ErrUncertain
	}
	if tx.Commit() != nil || dir.Sync() != nil || !base.current() || !alive() {
		return ErrUncertain
	}
	return nil
}

func OpenActivePhases(ctx context.Context, path string, b ActivePhaseBinding, write bool) (*ActivePhaseStore, error) {
	if !b.valid() || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" ||
		(write && !activePhaseWritableFS(path)) {
		return nil, ErrUnavailable
	}
	base, err := open(path, b.Custodian, write)
	if err != nil {
		return nil, err
	}
	if write && !activePhaseWritableFS(base.path) {
		_ = base.Close()
		return nil, ErrUnavailable
	}
	s := &ActivePhaseStore{base: base, binding: b}
	if _, err := s.Inspect(ctx); err != nil {
		_ = base.Close()
		return nil, err
	}
	return s, nil
}

func (s *ActivePhaseStore) Close() error {
	if s == nil {
		return nil
	}
	return s.base.Close()
}

func activePhaseCatalog(ctx context.Context, tx *sql.Tx) bool {
	rows, err := tx.QueryContext(ctx, `SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name,tbl_name LIMIT ?`, activePhaseCatalogCount+1)
	if err != nil {
		return false
	}
	defer rows.Close()
	h := sha256.New()
	var records int
	for rows.Next() {
		records++
		if records > activePhaseCatalogCount {
			return false
		}
		var kind, name, table string
		var def sql.NullString
		if rows.Scan(&kind, &name, &table, &def) != nil || len(kind) > 32 || len(name) > 128 ||
			len(table) > 128 || len(def.String) > 8192 {
			return false
		}
		for _, v := range []sql.NullString{{String: kind, Valid: true}, {String: name, Valid: true}, {String: table, Valid: true}, def} {
			if !v.Valid {
				_, _ = h.Write([]byte{0})
				continue
			}
			var prefix [5]byte
			prefix[0] = 1
			binary.BigEndian.PutUint32(prefix[1:], uint32(len(v.String)))
			_, _ = h.Write(prefix[:])
			_, _ = h.Write([]byte(v.String))
		}
	}
	return records == activePhaseCatalogCount && rows.Err() == nil && hex.EncodeToString(h.Sum(nil)) == activePhaseCatalogSHA256
}

func (s *ActivePhaseStore) check(ctx context.Context, tx *sql.Tx, write bool) (string, error) {
	var app, ver, sync int
	var mode string
	var b ActivePhaseBinding
	var key []byte
	if tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != activePhaseAppID ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&ver) != nil || ver != 1 ||
		tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) != nil || mode != "delete" ||
		(write && (tx.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync) != nil || sync != 2)) ||
		!activePhaseCatalog(ctx, tx) ||
		tx.QueryRowContext(ctx, "SELECT authority,scope,lineage,writer_key,writer_generation,genesis FROM phase_binding WHERE id=1").Scan(
			&b.Custodian.Authority, &b.Custodian.Scope, &b.Custodian.Lineage, &key, &b.WriterGeneration, &b.GenesisSHA256) != nil ||
		len(key) != ed25519.PublicKeySize || !digest(b.GenesisSHA256) {
		return "", ErrUnavailable
	}
	copy(b.WriterPublicKey[:], key)
	if b != s.binding {
		return "", ErrUnavailable
	}
	return b.GenesisSHA256, nil
}

const activePhaseProjection = "SELECT operation_id,kind,command_digest,next_epoch,before_digest,reserve_signature,next_digest,completion_signature FROM active_phases "

func (s *ActivePhaseStore) scan(row *sql.Row) (*ActivePhaseReceipt, error) {
	var r ActivePhaseReceipt
	var reserve, complete []byte
	var next uint64
	var after sql.NullString
	err := row.Scan(&r.Intent.OperationID, &r.Intent.Kind, &r.Intent.CommandSHA256, &next,
		&r.Intent.Previous.CheckpointSHA256, &reserve, &after, &complete)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil || next < 2 {
		return nil, ErrUnavailable
	}
	r.Intent.Previous.Epoch = next - 1
	msg, err := ActivePhaseReservationMessage(s.binding, r.Intent)
	if err != nil || !activePhaseAuthorized(s.binding, msg, reserve) {
		return nil, ErrUnavailable
	}
	if !after.Valid {
		if complete != nil {
			return nil, ErrUnavailable
		}
		r.Held = true
		return &r, nil
	}
	r.Next = Head{Epoch: next, CheckpointSHA256: after.String}
	msg, err = ActivePhaseCompletionMessage(s.binding, ActivePhaseCompletion{Intent: r.Intent, Next: r.Next})
	if err != nil || !activePhaseAuthorized(s.binding, msg, complete) {
		return nil, ErrUnavailable
	}
	return &r, nil
}

func (s *ActivePhaseStore) status(ctx context.Context, tx *sql.Tx, genesis string) (ActivePhaseStatus, error) {
	var v ActivePhaseStatus
	var tip, count uint64
	if tx.QueryRowContext(ctx, "SELECT epoch,digest FROM phase_head WHERE id=1").Scan(&v.Head.Epoch, &v.Head.CheckpointSHA256) != nil ||
		!v.Head.valid() || (v.Head.Epoch == 1 && v.Head.CheckpointSHA256 != genesis) ||
		tx.QueryRowContext(ctx, "SELECT coalesce(max(next_epoch),1),count(*) FROM active_phases WHERE next_digest IS NOT NULL").Scan(&tip, &count) != nil ||
		tip != v.Head.Epoch || count != tip-1 {
		return ActivePhaseStatus{}, ErrUnavailable
	}
	var broken bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM active_phases a LEFT JOIN active_phases p
 ON p.next_epoch=a.next_epoch-1 AND p.next_digest IS NOT NULL
 WHERE (a.next_epoch=2 AND a.before_digest!=?) OR
       (a.next_epoch>2 AND (p.next_epoch IS NULL OR a.before_digest!=p.next_digest)))`, genesis).Scan(&broken) != nil || broken {
		return ActivePhaseStatus{}, ErrUnavailable
	}
	if v.Head.Epoch > 1 {
		last, err := s.scan(tx.QueryRowContext(ctx, activePhaseProjection+"WHERE next_epoch=?", v.Head.Epoch))
		if err != nil || last == nil || last.Held || last.Next != v.Head {
			return ActivePhaseStatus{}, ErrUnavailable
		}
	}
	held, err := s.scan(tx.QueryRowContext(ctx, activePhaseProjection+"WHERE next_digest IS NULL"))
	if err != nil {
		return ActivePhaseStatus{}, err
	}
	if held != nil {
		if !held.Held || held.Intent.Previous != v.Head {
			return ActivePhaseStatus{}, ErrUnavailable
		}
		v.Pending = &held.Intent
	}
	return v, nil
}

func (s *ActivePhaseStore) tx(ctx context.Context, write bool, f func(context.Context, *sql.Tx, ActivePhaseStatus) error) error {
	if s == nil || !s.base.current() || (write && (!s.base.writable || !activePhaseWritableFS(s.base.path))) {
		return ErrUnavailable
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	if !alive() {
		return ErrUnavailable
	}
	tx, err := s.base.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback()
	genesis, err := s.check(ctx, tx, write)
	if err != nil {
		return err
	}
	st, err := s.status(ctx, tx, genesis)
	if err != nil {
		return err
	}
	if err := f(ctx, tx, st); err != nil {
		return err
	}
	if !alive() || !s.base.current() {
		return ErrUnavailable
	}
	if err := tx.Commit(); err != nil || !s.base.current() || !alive() {
		if write {
			return ErrUncertain
		}
		return ErrUnavailable
	}
	return nil
}

func (s *ActivePhaseStore) Inspect(ctx context.Context) (ActivePhaseStatus, error) {
	var out ActivePhaseStatus
	err := s.tx(ctx, false, func(_ context.Context, _ *sql.Tx, st ActivePhaseStatus) error {
		out = st
		return nil
	})
	if err != nil {
		return ActivePhaseStatus{}, err
	}
	return out, nil
}

// Published refuses to represent a pending or uncertain phase as settled.
func (s *ActivePhaseStore) Published(ctx context.Context) (Head, error) {
	st, err := s.Inspect(ctx)
	if err != nil {
		return Head{}, err
	}
	if st.Pending != nil {
		return Head{}, ErrHeld
	}
	return st.Head, nil
}

// Original returns the independently stored receipt for only this phase ID.
func (s *ActivePhaseStore) Original(ctx context.Context, id string) (*ActivePhaseReceipt, error) {
	if !digest(id) {
		return nil, ErrUnavailable
	}
	var out *ActivePhaseReceipt
	err := s.tx(ctx, false, func(ctx context.Context, tx *sql.Tx, _ ActivePhaseStatus) error {
		var err error
		out, err = s.scan(tx.QueryRowContext(ctx, activePhaseProjection+"WHERE operation_id=?", id))
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Reserve commits the signed hold before returning it. It reserves exactly
// the current head and original phase; no next digest is guessed or required.
func (s *ActivePhaseStore) Reserve(ctx context.Context, p ActivePhaseIntent, signature []byte) (ActivePhaseReceipt, error) {
	if s == nil || len(signature) != ed25519.SignatureSize {
		return ActivePhaseReceipt{}, ErrUnavailable
	}
	sig := [ed25519.SignatureSize]byte(signature)
	msg, err := ActivePhaseReservationMessage(s.binding, p)
	if err != nil || !activePhaseAuthorized(s.binding, msg, sig[:]) {
		return ActivePhaseReceipt{}, ErrUnavailable
	}
	var out ActivePhaseReceipt
	err = s.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, st ActivePhaseStatus) error {
		existing, err := s.scan(tx.QueryRowContext(ctx, activePhaseProjection+"WHERE operation_id=?", p.OperationID))
		if err != nil {
			return err
		}
		if existing != nil {
			if existing.Intent != p {
				return ErrConflict
			}
			if existing.Held {
				return ErrHeld // inspect the original hold; never re-acquire it
			}
			out = *existing
			return nil
		}
		if st.Pending != nil {
			return ErrHeld
		}
		if st.Head != p.Previous {
			return ErrConflict
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO active_phases VALUES(?,?,?,?,?,?,NULL,NULL)",
			p.Previous.Epoch+1, p.OperationID, p.Kind, p.CommandSHA256, p.Previous.CheckpointSHA256, sig[:]); err != nil {
			return ErrUncertain
		}
		out = ActivePhaseReceipt{Intent: p, Held: true}
		return nil
	})
	if err != nil {
		return ActivePhaseReceipt{}, err
	}
	return out, nil
}

// Complete advances only the exact signed original held phase. Any ambiguous
// result retains the hold until the caller verifies the original outcome;
// there is intentionally no abort, skip or implicit replacement. The
// terminal facts and their checkpoint must be independently evidenced by
// the installed caller; a valid writer signature alone proves neither.
func (s *ActivePhaseStore) Complete(ctx context.Context, p ActivePhaseCompletion, signature []byte) (ActivePhaseReceipt, error) {
	if s == nil || len(signature) != ed25519.SignatureSize {
		return ActivePhaseReceipt{}, ErrUnavailable
	}
	sig := [ed25519.SignatureSize]byte(signature)
	msg, err := ActivePhaseCompletionMessage(s.binding, p)
	if err != nil || !activePhaseAuthorized(s.binding, msg, sig[:]) {
		return ActivePhaseReceipt{}, ErrUnavailable
	}
	var out ActivePhaseReceipt
	err = s.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, st ActivePhaseStatus) error {
		existing, err := s.scan(tx.QueryRowContext(ctx, activePhaseProjection+"WHERE operation_id=?", p.Intent.OperationID))
		if err != nil {
			return err
		}
		if existing == nil || existing.Intent != p.Intent {
			return ErrConflict
		}
		if !existing.Held {
			if existing.Next != p.Next {
				return ErrConflict
			}
			out = *existing
			return nil
		}
		if st.Pending == nil || *st.Pending != p.Intent || st.Head != p.Intent.Previous {
			return ErrConflict
		}
		var reused bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM phase_binding WHERE genesis=? UNION ALL
SELECT 1 FROM active_phases WHERE next_digest=?)`, p.Next.CheckpointSHA256, p.Next.CheckpointSHA256).Scan(&reused); err != nil {
			return ErrUnavailable
		}
		if reused {
			return ErrConflict
		}
		result, err := tx.ExecContext(ctx, "UPDATE active_phases SET next_digest=?,completion_signature=? WHERE operation_id=? AND next_digest IS NULL",
			p.Next.CheckpointSHA256, sig[:], p.Intent.OperationID)
		if err != nil || !one(result) {
			return ErrUncertain
		}
		result, err = tx.ExecContext(ctx, "UPDATE phase_head SET epoch=?,digest=? WHERE id=1 AND epoch=? AND digest=?",
			p.Next.Epoch, p.Next.CheckpointSHA256, p.Intent.Previous.Epoch, p.Intent.Previous.CheckpointSHA256)
		if err != nil || !one(result) {
			return ErrUncertain
		}
		out = ActivePhaseReceipt{Intent: p.Intent, Next: p.Next}
		return nil
	})
	if err != nil {
		return ActivePhaseReceipt{}, err
	}
	return out, nil
}
