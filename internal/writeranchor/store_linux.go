// Package writeranchor is a separately administered checkpoint custodian.
// It has no GARM client, credential, mutation route, or dispatch authority.
package writeranchor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"github.com/mattn/go-sqlite3"
	"golang.org/x/sys/unix"
	"net/url"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

var (
	ErrUnavailable = errors.New("independent checkpoint unavailable")
	ErrHeld        = errors.New("independent checkpoint has a held original advance")
	ErrConflict    = errors.New("checkpoint does not match exact original advance")
	ErrUncertain   = errors.New("custodian transaction outcome unknown; inspect the exact original request")
)

const (
	Protocol      = "garm-independent-writer-anchor/v1"
	maxEpoch      = 1<<53 - 1
	budget        = 5 * time.Second
	applicationID = 0x47574331
)

type Binding struct {
	Authority string `json:"authority"`
	Scope     string `json:"scope"`
	Lineage   string `json:"lineage"`
}

func (b Binding) valid() bool {
	return digest(b.Authority) && digest(b.Scope) && digest(b.Lineage) && b.Authority != b.Scope && b.Authority != b.Lineage && b.Scope != b.Lineage
}

type Head struct {
	Epoch            uint64 `json:"epoch"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
}

func (h Head) valid() bool { return h.Epoch > 0 && h.Epoch <= maxEpoch && digest(h.CheckpointSHA256) }

type Advance struct {
	RequestID string `json:"request_id"`
	Previous  Head   `json:"previous"`
	Next      Head   `json:"next"`
}

func (a Advance) valid() bool {
	return digest(a.RequestID) && a.Previous.valid() && a.Next.valid() && a.Next.Epoch == a.Previous.Epoch+1 && a.Next.CheckpointSHA256 != a.Previous.CheckpointSHA256
}

type Receipt struct {
	Advance Advance `json:"advance"`
	State   string  `json:"state"`
}
type Status struct {
	Head            Head     `json:"head"`
	Pending         *Advance `json:"pending,omitempty"`
	LatestCommitted *Advance `json:"latest_committed,omitempty"`
}

const schema = `
CREATE TABLE lineage(id INTEGER PRIMARY KEY CHECK(id=1),authority TEXT NOT NULL,scope TEXT NOT NULL,lineage TEXT NOT NULL,genesis TEXT NOT NULL CHECK(length(genesis)=64)) STRICT;
CREATE TRIGGER lineage_update BEFORE UPDATE ON lineage BEGIN SELECT RAISE(ABORT,'immutable scope'); END;
CREATE TRIGGER lineage_insert BEFORE INSERT ON lineage WHEN EXISTS(SELECT 1 FROM lineage) BEGIN SELECT RAISE(ABORT,'immutable scope'); END;
CREATE TRIGGER lineage_delete BEFORE DELETE ON lineage BEGIN SELECT RAISE(ABORT,'immutable scope'); END;
CREATE TABLE head(id INTEGER PRIMARY KEY CHECK(id=1),epoch INTEGER NOT NULL CHECK(epoch BETWEEN 1 AND 9007199254740991),digest TEXT NOT NULL CHECK(length(digest)=64)) STRICT;
CREATE TRIGGER head_progress BEFORE UPDATE ON head WHEN new.id!=old.id OR new.epoch!=old.epoch+1 OR new.digest=old.digest BEGIN SELECT RAISE(ABORT,'forward advance required'); END;
CREATE TRIGGER head_insert BEFORE INSERT ON head WHEN EXISTS(SELECT 1 FROM head) BEGIN SELECT RAISE(ABORT,'head already initialized'); END;
CREATE TRIGGER head_delete BEFORE DELETE ON head BEGIN SELECT RAISE(ABORT,'immutable identity'); END;
CREATE TABLE advances(next_epoch INTEGER PRIMARY KEY CHECK(next_epoch BETWEEN 2 AND 9007199254740991),request_id TEXT NOT NULL UNIQUE CHECK(length(request_id)=64),before_epoch INTEGER NOT NULL CHECK(before_epoch=next_epoch-1),before_digest TEXT NOT NULL CHECK(length(before_digest)=64),next_digest TEXT NOT NULL CHECK(length(next_digest)=64 AND next_digest!=before_digest),state TEXT NOT NULL CHECK(state IN ('held','committed'))) STRICT;
CREATE UNIQUE INDEX advance_one_hold ON advances((1)) WHERE state='held';
CREATE INDEX advance_state_epoch ON advances(state,next_epoch);
CREATE TRIGGER advance_insert BEFORE INSERT ON advances WHEN EXISTS(SELECT 1 FROM advances WHERE next_epoch=new.next_epoch OR request_id=new.request_id) BEGIN SELECT RAISE(ABORT,'original request already exists'); END;
CREATE TRIGGER advance_update BEFORE UPDATE ON advances WHEN old.state!='held' OR new.state!='committed' OR new.request_id!=old.request_id OR new.before_epoch!=old.before_epoch OR new.next_epoch!=old.next_epoch OR new.before_digest!=old.before_digest OR new.next_digest!=old.next_digest BEGIN SELECT RAISE(ABORT,'same held request required'); END;
CREATE TRIGGER advance_delete BEFORE DELETE ON advances BEGIN SELECT RAISE(ABORT,'cannot delete advance'); END;
PRAGMA application_id=1196901169;
PRAGMA user_version=1;
`

type Store struct {
	db           *sql.DB
	path         string
	binding      Binding
	file, parent os.FileInfo
	writable     bool
}

func digest(s string) bool {
	var z [32]byte
	if len(s) != 64 {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && hex.EncodeToString(b) == s && s != hex.EncodeToString(z[:])
}
func private(path string, dir bool) (os.FileInfo, bool) {
	info, e := os.Lstat(path)
	if e != nil {
		return nil, false
	}
	return info, privateInfo(info, dir)
}
func privateInfo(info os.FileInfo, dir bool) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return info.Mode() == os.ModeDir|0700
	}
	return info.Mode() == 0600 && st.Nlink == 1
}
func localFS(path string) bool {
	var s unix.Statfs_t
	if unix.Statfs(path, &s) != nil {
		return false
	}
	switch uint32(s.Type) {
	case unix.EXT4_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.TMPFS_MAGIC, 0x2fc12fc1:
		return true
	}
	return false
}
func sidecars(path string, allowRollback bool) bool {
	for _, x := range []string{"-wal", "-shm", "-journal"} {
		// A rollback journal can disappear between two stats during commit.
		// Validate the exact entry we observed, including ownership and links.
		info, e := os.Lstat(path + x)
		if errors.Is(e, os.ErrNotExist) {
			continue
		}
		if x != "-journal" || !allowRollback {
			return false
		}
		if e != nil || !privateInfo(info, false) {
			return false
		}
	}
	return true
}
func open(path string, b Binding, write bool) (*Store, error) {
	if !b.valid() || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || !localFS(path) {
		return nil, ErrUnavailable
	}
	d, dok := private(filepath.Dir(path), true)
	f, fok := private(path, false)
	if !dok || !fok || !sidecars(path, true) {
		return nil, ErrUnavailable
	}
	u := url.URL{Scheme: "file", Path: path}
	if write {
		u.RawQuery = "mode=rw&_txlock=immediate&_synchronous=FULL&_busy_timeout=250"
	} else {
		u.RawQuery = "mode=ro&_query_only=1&_busy_timeout=250"
	}
	db, e := sql.Open("sqlite3", u.String())
	if e != nil {
		return nil, ErrUnavailable
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	s := &Store{db: db, path: path, binding: b, file: f, parent: d, writable: write}
	if !s.current() {
		_ = db.Close()
		return nil, ErrUnavailable
	}
	return s, nil
}
func (s *Store) current() bool {
	if s == nil || s.db == nil {
		return false
	}
	p, pok := private(filepath.Dir(s.path), true)
	f, fok := private(s.path, false)
	return pok && fok && os.SameFile(s.parent, p) && os.SameFile(s.file, f) && sidecars(s.path, true)
}
func (s *Store) Close() error {
	if s == nil || s.db == nil {
		return nil
	}
	return s.db.Close()
}
func cut(ctx context.Context) (context.Context, context.CancelFunc, func() bool) {
	if ctx == nil {
		return context.Background(), func() {}, func() bool { return false }
	}
	now := time.Now()
	limit := budget
	if d, ok := ctx.Deadline(); ok && d.Sub(now) < limit {
		limit = d.Sub(now)
	}
	expires := now.Add(limit)
	out, cancel := context.WithDeadline(ctx, expires)
	return out, cancel, func() bool { return ctx.Err() == nil && out.Err() == nil && time.Now().Before(expires) }
}

// Initialize is explicit first use, never a recovery command. It does not adopt
// an existing file, and an interrupted initialization must be inspected.
func Initialize(ctx context.Context, path string, b Binding, head Head) error {
	if !b.valid() || !head.valid() || head.Epoch != 1 || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" || !sidecars(path, false) {
		return ErrUnavailable
	}
	dir := filepath.Dir(path)
	if _, ok := private(dir, true); !ok || !localFS(dir) {
		return ErrUnavailable
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	if !alive() {
		return ErrUnavailable
	}
	dp, e := os.Open(dir)
	if e != nil {
		return ErrUnavailable
	}
	defer dp.Close()
	fd, e := syscall.Open(path, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return ErrUnavailable
	}
	if syscall.Close(fd) != nil {
		return ErrUncertain
	}
	s, e := open(path, b, true)
	if e != nil {
		return ErrUncertain
	}
	defer s.Close()
	tx, e := s.db.BeginTx(ctx, nil)
	if e != nil {
		return ErrUncertain
	}
	defer tx.Rollback()
	if _, e = tx.ExecContext(ctx, schema); e != nil {
		return ErrUncertain
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO lineage VALUES(1,?,?,?,?)", b.Authority, b.Scope, b.Lineage, head.CheckpointSHA256); e != nil {
		return ErrUncertain
	}
	if _, e = tx.ExecContext(ctx, "INSERT INTO head VALUES(1,1,?)", head.CheckpointSHA256); e != nil || !s.current() || !alive() {
		return ErrUncertain
	}
	if tx.Commit() != nil || dp.Sync() != nil || !s.current() || !alive() {
		return ErrUncertain
	}
	return nil
}

// Open performs no create, migration, rebind, or advance.
func Open(ctx context.Context, path string, b Binding, write bool) (*Store, error) {
	s, e := open(path, b, write)
	if e != nil {
		return nil, e
	}
	if _, e = s.Inspect(ctx); e != nil {
		_ = s.Close()
		return nil, e
	}
	return s, nil
}
func (s *Store) check(ctx context.Context, tx *sql.Tx, write bool) bool {
	var app, ver, sync int
	var mode string
	var b Binding
	return tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) == nil && app == applicationID &&
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&ver) == nil && ver == 1 &&
		tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) == nil && mode == "delete" &&
		(!write || (tx.QueryRowContext(ctx, "PRAGMA synchronous").Scan(&sync) == nil && sync == 2)) &&
		catalogMatches(ctx, tx) &&
		tx.QueryRowContext(ctx, "SELECT authority,scope,lineage FROM lineage WHERE id=1").Scan(&b.Authority, &b.Scope, &b.Lineage) == nil && b == s.binding
}

// v1 has exactly one initializer and no migration path. The full logical
// catalog must match its pinned SQL, including implicit/explicit indexes and
// append-only triggers. Root page positions are not logical definitions.
const catalogV1SHA256 = "4cbb6e62ad44cda1ea512251e56228fe747bb914f5a7bfd75ba4a2816af770c7"

func catalogMatches(ctx context.Context, tx *sql.Tx) bool {
	var count int
	var oversized bool
	if tx.QueryRowContext(ctx, `SELECT count(*),coalesce(max(length(type)>32 OR length(name)>128 OR length(tbl_name)>128 OR coalesce(length(sql)>8192,0)),0) FROM main.sqlite_schema`).Scan(&count, &oversized) != nil || count != 15 || oversized {
		return false
	}
	rows, err := tx.QueryContext(ctx, `SELECT type,name,tbl_name,sql FROM main.sqlite_schema ORDER BY type,name,tbl_name`)
	if err != nil {
		return false
	}
	defer rows.Close()
	h := sha256.New()
	count = 0
	for rows.Next() {
		count++
		var kind, name, table string
		var definition sql.NullString
		if rows.Scan(&kind, &name, &table, &definition) != nil {
			return false
		}
		for _, field := range []sql.NullString{{String: kind, Valid: true}, {String: name, Valid: true}, {String: table, Valid: true}, definition} {
			if !field.Valid {
				h.Write([]byte{0})
				continue
			}
			var prefix [5]byte
			prefix[0] = 1
			binary.BigEndian.PutUint32(prefix[1:], uint32(len(field.String)))
			h.Write(prefix[:])
			h.Write([]byte(field.String))
		}
	}
	return count == 15 && rows.Err() == nil && hex.EncodeToString(h.Sum(nil)) == catalogV1SHA256
}

const projection = "SELECT request_id,before_epoch,before_digest,next_epoch,next_digest,state FROM advances "

func scanReceipt(row *sql.Row) (*Receipt, error) {
	var r Receipt
	e := row.Scan(&r.Advance.RequestID, &r.Advance.Previous.Epoch, &r.Advance.Previous.CheckpointSHA256, &r.Advance.Next.Epoch, &r.Advance.Next.CheckpointSHA256, &r.State)
	if errors.Is(e, sql.ErrNoRows) {
		return nil, nil
	}
	if e != nil || !r.Advance.valid() || (r.State != "held" && r.State != "committed") {
		return nil, ErrUnavailable
	}
	return &r, nil
}
func readStatus(ctx context.Context, tx *sql.Tx) (Status, error) {
	var v Status
	var max, committed uint64
	var held int
	var genesis string
	if tx.QueryRowContext(ctx, "SELECT genesis FROM lineage WHERE id=1").Scan(&genesis) != nil || !digest(genesis) ||
		tx.QueryRowContext(ctx, "SELECT epoch,digest FROM head WHERE id=1").Scan(&v.Head.Epoch, &v.Head.CheckpointSHA256) != nil || !v.Head.valid() ||
		(v.Head.Epoch == 1 && v.Head.CheckpointSHA256 != genesis) ||
		tx.QueryRowContext(ctx, "SELECT coalesce(max(next_epoch),1),count(*) FROM advances WHERE state='committed'").Scan(&max, &committed) != nil || max != v.Head.Epoch || committed != max-1 ||
		tx.QueryRowContext(ctx, "SELECT count(*) FROM advances WHERE state='held'").Scan(&held) != nil || held < 0 || held > 1 {
		return Status{}, ErrUnavailable
	}
	// Each retained committed receipt must extend the exact original
	// predecessor; a latest head with a broken historical chain is not a
	// supported independent checkpoint.
	var broken bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(
  SELECT 1 FROM advances a LEFT JOIN advances p ON p.next_epoch=a.before_epoch AND p.state='committed'
  WHERE a.state='committed' AND ((a.before_epoch=1 AND a.before_digest<>?) OR
    (a.before_epoch>1 AND (p.next_epoch IS NULL OR p.next_digest<>a.before_digest)))
 )`, genesis).Scan(&broken) != nil || broken {
		return Status{}, ErrUnavailable
	}
	if v.Head.Epoch > 1 {
		r, e := scanReceipt(tx.QueryRowContext(ctx, projection+"WHERE next_epoch=? AND state='committed'", v.Head.Epoch))
		if e != nil || r == nil || r.Advance.Next != v.Head {
			return Status{}, ErrUnavailable
		}
		v.LatestCommitted = &r.Advance
	}
	if held == 1 {
		r, e := scanReceipt(tx.QueryRowContext(ctx, projection+"WHERE state='held'"))
		if e != nil || r == nil || r.Advance.Previous != v.Head {
			return Status{}, ErrUnavailable
		}
		v.Pending = &r.Advance
	}
	return v, nil
}
func (s *Store) tx(ctx context.Context, write bool, op func(context.Context, *sql.Tx, Status) error) error {
	if !s.current() || (write && !s.writable) {
		return ErrUnavailable
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	if !alive() {
		return ErrUnavailable
	}
	// A competing BEGIN IMMEDIATE can hold the lock longer than a single
	// SQLite busy interval. Wait only for acquisition, inside the original
	// request deadline. Never retry a mutation or an uncertain commit.
	var tx *sql.Tx
	for {
		var err error
		tx, err = s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: !write})
		if err == nil {
			break
		}
		var sqliteErr sqlite3.Error
		if !write || !errors.As(err, &sqliteErr) || sqliteErr.Code != sqlite3.ErrBusy || !alive() || !s.current() {
			return ErrUnavailable
		}
	}
	defer tx.Rollback()
	if !alive() || !s.current() || !s.check(ctx, tx, write) {
		return ErrUnavailable
	}
	status, e := readStatus(ctx, tx)
	if e != nil {
		return e
	}
	if e := op(ctx, tx, status); e != nil {
		return e
	}
	if !alive() || !s.current() || tx.Commit() != nil || !alive() || !s.current() {
		if write {
			return ErrUncertain
		}
		return ErrUnavailable
	}
	return nil
}
func (s *Store) Inspect(ctx context.Context) (Status, error) {
	var v Status
	e := s.tx(ctx, false, func(_ context.Context, _ *sql.Tx, state Status) error { v = state; return nil })
	if e != nil {
		return Status{}, e
	}
	return v, nil
}
func (s *Store) Original(ctx context.Context, id string) (*Receipt, error) {
	if !digest(id) {
		return nil, ErrConflict
	}
	var out *Receipt
	e := s.tx(ctx, false, func(ctx context.Context, tx *sql.Tx, _ Status) error {
		var e error
		out, e = scanReceipt(tx.QueryRowContext(ctx, projection+"WHERE request_id=?", id))
		return e
	})
	if e != nil {
		return nil, e
	}
	if out == nil {
		return nil, ErrConflict
	}
	return out, nil
}
func (s *Store) Published(ctx context.Context) (Head, error) {
	v, e := s.Inspect(ctx)
	if e != nil {
		return Head{}, e
	}
	if v.Pending != nil {
		return Head{}, ErrHeld
	}
	return v.Head, nil
}

// Prepare latches the exact next epoch before publication. No discard or replay.
func (s *Store) Prepare(ctx context.Context, a Advance) error {
	if !a.valid() {
		return ErrConflict
	}
	return s.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, v Status) error {
		if v.Pending != nil {
			return ErrHeld
		}
		if v.Head != a.Previous {
			return ErrConflict
		}
		var used bool
		if tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM advances WHERE request_id=?)", a.RequestID).Scan(&used) != nil {
			return ErrUnavailable
		}
		if used {
			return ErrConflict
		}
		if _, e := tx.ExecContext(ctx, "INSERT INTO advances VALUES(?,?,?,?,?,'held')", a.Next.Epoch, a.RequestID, a.Previous.Epoch, a.Previous.CheckpointSHA256, a.Next.CheckpointSHA256); e != nil {
			return ErrUncertain
		}
		return nil
	})
}

// Commit changes head and the immutable original receipt atomically. An
// interruption leaves a held request, or its exact committed receipt, never a
// permit to retry or infer what happened to a stock GARM request.
func (s *Store) Commit(ctx context.Context, a Advance) error {
	if !a.valid() {
		return ErrConflict
	}
	return s.tx(ctx, true, func(ctx context.Context, tx *sql.Tx, v Status) error {
		if v.Head != a.Previous || v.Pending == nil || *v.Pending != a {
			return ErrConflict
		}
		if err := compareAndAdvanceHead(ctx, tx, a); err != nil {
			return err
		}
		r, e := tx.ExecContext(ctx, "UPDATE advances SET state='committed' WHERE next_epoch=? AND request_id=? AND state='held'", a.Next.Epoch, a.RequestID)
		if e != nil || !one(r) {
			return ErrUncertain
		}
		return nil
	})
}
func compareAndAdvanceHead(ctx context.Context, tx *sql.Tx, a Advance) error {
	r, e := tx.ExecContext(ctx, "UPDATE head SET epoch=?,digest=? WHERE id=1 AND epoch=? AND digest=?", a.Next.Epoch, a.Next.CheckpointSHA256, a.Previous.Epoch, a.Previous.CheckpointSHA256)
	if e != nil || !one(r) {
		return ErrUncertain
	}
	return nil
}

func one(r sql.Result) bool {
	if r == nil {
		return false
	}
	n, e := r.RowsAffected()
	return e == nil && n == 1
}
