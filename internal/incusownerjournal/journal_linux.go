// Package incusownerjournal records intent and a one-shot dispatch claim for
// a future separately credential-owning broker. It has no transport, terminal
// outcome or successor activation API. SQLite commits serialize cooperating
// handles on one journal; they do not prove native exclusivity, stop a granted
// dispatcher, or resist rollback to an older copy with the same lineage.
package incusownerjournal

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"syscall"

	_ "github.com/mattn/go-sqlite3"
)

var (
	ErrJournal = errors.New("invalid or unavailable Incus owner journal")
	ErrDenied  = errors.New("Incus owner journal rejected operation")
)

const applicationID = 0x494f574a
const schema = `
PRAGMA application_id=1229936458;
PRAGMA user_version=2;
CREATE TABLE owner_epoch (
 id INTEGER PRIMARY KEY CHECK (id=1),
 lineage TEXT NOT NULL CHECK (length(lineage)=64),
 scope TEXT NOT NULL CHECK (length(scope)=64),
 epoch INTEGER NOT NULL CHECK (epoch IN (1,2))
) STRICT;
CREATE TABLE accepted_intent (
 request TEXT PRIMARY KEY CHECK (length(request)=64),
 digest TEXT NOT NULL CHECK (length(digest)=64),
 epoch INTEGER NOT NULL CHECK (epoch=1),
 dispatch_claimed INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_claimed IN (0,1))
) STRICT;
CREATE TABLE terminal_witness (
 request TEXT PRIMARY KEY REFERENCES accepted_intent(request),
 evidence TEXT NOT NULL CHECK (length(evidence)=64)
) STRICT;
CREATE TRIGGER terminal_witness_immutable_update BEFORE UPDATE ON terminal_witness BEGIN SELECT RAISE(ABORT,'terminal witness immutable'); END;
CREATE TRIGGER terminal_witness_immutable_delete BEFORE DELETE ON terminal_witness BEGIN SELECT RAISE(ABORT,'terminal witness immutable'); END;`

// Journal belongs in the owner's private durable state directory, separate from
// its clients' state. The scope digest binds the enrolled native asset/project
// and operation protocol; the caller authenticates enrollment independently.
type Journal struct {
	db      *sql.DB
	lineage string
}

type Intent struct {
	Epoch         int64
	Request       string // stable request digest
	PayloadDigest string // canonical operation envelope digest
}

type State struct {
	Epoch              int64
	Stopped            bool
	Accepted           int64 // retained intents, including dispatch claims
	DispatchUnresolved int64 // granted but no authoritative outcomes recorded
}

func validDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	raw, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(raw) == v && v != "0000000000000000000000000000000000000000000000000000000000000000"
}

func privatePath(path string) (string, error) {
	if path == "" {
		return "", ErrJournal
	}
	p, err := filepath.Abs(path)
	if err != nil {
		return "", ErrJournal
	}
	parent, err := os.Lstat(filepath.Dir(p))
	if err != nil || !parent.IsDir() || !private(parent) {
		return "", ErrJournal
	}
	return p, nil
}

func private(info os.FileInfo) bool {
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Uid == uint32(os.Geteuid()) && info.Mode().Perm()&0077 == 0
}

func connect(path string) (*sql.DB, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || !private(info) {
		return nil, ErrJournal
	}
	if info.Sys().(*syscall.Stat_t).Nlink != 1 {
		return nil, ErrJournal
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=5000&_synchronous=FULL&_foreign_keys=on&_txlock=immediate"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return nil, ErrJournal
	}
	db.SetMaxOpenConns(1)
	return db, nil
}

// Initialize creates a new journal exactly once. Existing deployments must use
// Open; never initialize to bypass lost or unresolved authority state.
func Initialize(ctx context.Context, path, scope string) (*Journal, error) {
	if !validDigest(scope) {
		return nil, ErrJournal
	}
	path, err := privatePath(path)
	if err != nil {
		return nil, err
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, ErrJournal
	}
	lineage := hex.EncodeToString(raw[:])
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return nil, ErrJournal
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if err != nil {
		return nil, ErrJournal
	}
	if f.Close() != nil {
		return nil, ErrJournal
	}
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	if err := initialize(ctx, db, scope, lineage); err != nil {
		db.Close()
		return nil, err
	}
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		db.Close()
		return nil, ErrJournal
	}
	syncErr, closeErr := dir.Sync(), dir.Close()
	if syncErr != nil || closeErr != nil {
		db.Close()
		return nil, ErrJournal
	}
	return &Journal{db, lineage}, nil
}

func initialize(ctx context.Context, db *sql.DB, scope, lineage string) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, schema); err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	if _, err := tx.ExecContext(ctx, "INSERT INTO owner_epoch VALUES(1,?,?,1)", lineage, scope); err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	if err := tx.Commit(); err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	return nil
}

// Open requires the independently retained binding and exact journal schema.
// Historical v1 files are not migrated or silently accepted by this draft. Copying back an old
// snapshot with the same lineage cannot be detected by this module.
func Open(ctx context.Context, path, scope, lineage string) (*Journal, error) {
	if !validDigest(scope) || !validDigest(lineage) {
		return nil, ErrJournal
	}
	path, err := privatePath(path)
	if err != nil {
		return nil, err
	}
	db, err := connect(path)
	if err != nil {
		return nil, err
	}
	j := &Journal{db, lineage}
	var app, ver int
	var haveLineage, haveScope string
	if db.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != applicationID ||
		db.QueryRowContext(ctx, "PRAGMA user_version").Scan(&ver) != nil || ver != 2 ||
		db.QueryRowContext(ctx, "SELECT lineage,scope FROM owner_epoch WHERE id=1").Scan(&haveLineage, &haveScope) != nil ||
		haveLineage != lineage || haveScope != scope {
		j.Close()
		return nil, errors.Join(ErrJournal, ctx.Err())
	}
	if _, err := j.State(ctx); err != nil {
		j.Close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) Lineage() string { return j.lineage }
func (j *Journal) Close() error    { return j.db.Close() }

func (j *Journal) State(ctx context.Context) (State, error) {
	var s State
	err := j.db.QueryRowContext(ctx, `SELECT epoch,
		(SELECT count(*) FROM accepted_intent),
		(SELECT count(*) FROM accepted_intent WHERE dispatch_claimed=1)
		FROM owner_epoch WHERE id=1`).Scan(&s.Epoch, &s.Accepted, &s.DispatchUnresolved)
	if err != nil || (s.Epoch != 1 && s.Epoch != 2) {
		return State{}, errors.Join(ErrJournal, ctx.Err())
	}
	s.Stopped = s.Epoch != 1
	return s, nil
}

func validIntent(in Intent) bool {
	return in.Epoch == 1 && validDigest(in.Request) && validDigest(in.PayloadDigest)
}

// Accept persists an intent before permitting any claim. Duplicate request
// identifiers do not grant a fresh acceptance, even for an identical payload.
func (j *Journal) Accept(ctx context.Context, in Intent) error {
	if !validIntent(in) {
		return ErrDenied
	}
	return change(ctx, j.db, `INSERT INTO accepted_intent(request,digest,epoch)
		SELECT ?,?,epoch FROM owner_epoch WHERE id=1 AND epoch=?
		AND NOT EXISTS (SELECT 1 FROM accepted_intent WHERE dispatch_claimed=1)
		ON CONFLICT(request) DO NOTHING`, in.Request, in.PayloadDigest, in.Epoch)
}

// ClaimDispatch commits permission to attempt the exact accepted operation at
// most once. After this point, any error, crash, uncertain SQLite response or
// missing native result must NOT trigger an automatic retry.
func (j *Journal) ClaimDispatch(ctx context.Context, in Intent) error {
	if !validIntent(in) {
		return ErrDenied
	}
	return change(ctx, j.db, `UPDATE accepted_intent SET dispatch_claimed=1
		WHERE request=? AND digest=? AND epoch=? AND dispatch_claimed=0
		AND epoch=(SELECT epoch FROM owner_epoch WHERE id=1)
		AND NOT EXISTS (SELECT 1 FROM accepted_intent WHERE dispatch_claimed=1)`,
		in.Request, in.PayloadDigest, in.Epoch)
}

// StopNew is irreversible in this module. It rejects new claims/acceptances,
// but accepted work is retained, including an already granted dispatch. No
// state exposed by this API is a completed fence or release receipt.
func (j *Journal) StopNew(ctx context.Context) error {
	_, err := j.db.ExecContext(ctx, "UPDATE owner_epoch SET epoch=2 WHERE id=1")
	if err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	s, err := j.State(ctx)
	if err != nil || !s.Stopped {
		return errors.Join(ErrJournal, ctx.Err())
	}
	return nil
}

func change(ctx context.Context, db *sql.DB, stmt string, args ...any) error {
	r, err := db.ExecContext(ctx, stmt, args...)
	if err != nil {
		return errors.Join(ErrJournal, ctx.Err())
	}
	n, err := r.RowsAffected()
	if err != nil {
		return ErrJournal
	}
	if n != 1 {
		return ErrDenied
	}
	return ctx.Err()
}
