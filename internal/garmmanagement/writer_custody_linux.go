package garmmanagement

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

var (
	ErrWriterCustodyUnavailable = errors.New("local writer custody unavailable")
	ErrWriterCustodyBusy        = errors.New("another local writer owner holds custody")
	ErrWriterCheckpointMismatch = errors.New("independently retained local writer checkpoint does not match")
)

const (
	writerCheckpointFormat           = "garm-management-writer-checkpoint-v2"
	writerCheckpointBudget           = 5 * time.Second
	writerCheckpointMaxRows          = 100000
	writerCheckpointMaxBytes         = 64 << 20
	writerCheckpointMaxSchemaRecords = 128
)

// WriterCustodyPin is independently retained root configuration, not saved in
// the journal backup. The named lock is provisioned separately, never created
// or repinned by service startup. This pin grants no upstream authority.
type WriterCustodyPin struct {
	LockPath         string `json:"lock_path"`
	LockDevice       uint64 `json:"lock_device"`
	LockInode        uint64 `json:"lock_inode"`
	JournalDevice    uint64 `json:"journal_device"`
	JournalInode     uint64 `json:"journal_inode"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
}

// WriterCheckpoint describes one consistent local journal read, not the
// result of a remote operation, a writer grant or permission to activate.
type WriterCheckpoint struct {
	Format           string `json:"format"`
	LockDevice       uint64 `json:"lock_device"`
	LockInode        uint64 `json:"lock_inode"`
	JournalDevice    uint64 `json:"journal_device"`
	JournalInode     uint64 `json:"journal_inode"`
	CheckpointSHA256 string `json:"checkpoint_sha256"`
	Unresolved       uint64 `json:"unresolved"`
	WritesPermitted  bool   `json:"writes_permitted"`
}

type writerLock struct {
	path          string
	file          *os.File
	info          os.FileInfo
	device, inode uint64
}

func openWriterLock(journal, path string) (*writerLock, error) {
	// Keep the lock outside the journal data tree. The installed caller
	// additionally verifies the root-controlled ancestor chains.
	if !filepath.IsAbs(journal) || filepath.Clean(journal) != journal || !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrWriterCustodyUnavailable
	}
	if rel, err := filepath.Rel(filepath.Dir(journal), path); err != nil || !outsideWriterDirectory(rel) {
		return nil, ErrWriterCustodyUnavailable
	}
	if _, err := journalPath(path); err != nil {
		return nil, ErrWriterCustodyUnavailable
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrWriterCustodyUnavailable
	}
	f := os.NewFile(uintptr(fd), "local-writer-custody")
	keep := false
	defer func() {
		if !keep {
			_ = f.Close()
		}
	}()
	info, err := f.Stat()
	if err != nil || !validWriterLockInfo(info) {
		return nil, ErrWriterCustodyUnavailable
	}
	var stat unix.Stat_t
	var filesystem unix.Statfs_t
	if unix.Fstat(fd, &stat) != nil || stat.Nlink != 1 || unix.Fstatfs(fd, &filesystem) != nil || !localWriterFilesystem(int64(filesystem.Type)) {
		return nil, ErrWriterCustodyUnavailable
	}
	lock := &writerLock{path: path, file: f, info: info, device: uint64(stat.Dev), inode: uint64(stat.Ino)}
	if err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			return nil, ErrWriterCustodyBusy
		}
		return nil, ErrWriterCustodyUnavailable
	}
	if !lock.current() {
		return nil, ErrWriterCustodyUnavailable
	}
	keep = true
	return lock, nil
}

func outsideWriterDirectory(rel string) bool {
	return rel == ".." || len(rel) > 3 && rel[:3] == "../"
}

func validWriterLockInfo(info os.FileInfo) bool {
	return info != nil && info.Mode().IsRegular() && info.Mode().Perm() == 0600 && info.Size() == 0 && archiveOwned(info)
}

func localWriterFilesystem(kind int64) bool {
	// A local cooperating process lock. Network filesystems/FUSE and remote
	// writers are not part of this ownership contract.
	switch kind {
	case unix.EXT4_SUPER_MAGIC, unix.BTRFS_SUPER_MAGIC, unix.XFS_SUPER_MAGIC, unix.OVERLAYFS_SUPER_MAGIC, unix.TMPFS_MAGIC, 0x2fc12fc1: // ZFS
		return true
	default:
		return false
	}
}

func (l *writerLock) current() bool {
	if l == nil || l.file == nil {
		return false
	}
	info, err := os.Lstat(l.path)
	return err == nil && validWriterLockInfo(info) && os.SameFile(l.info, info)
}

// InspectWriterCustody reads an exact committed checkpoint of an existing bound
// journal under the same pre-provisioned process lock, using no upstream IO and
// never editing the journal. Retain its result outside the journal restore
// domain, during a supervised checkpoint ceremony. This does not authorize
// replacing the pin to silence an unexpected refusal.
func InspectWriterCustody(ctx context.Context, journal, lineage, lockPath string) (WriterCheckpoint, error) {
	lock, err := openWriterLock(journal, lockPath)
	if err != nil {
		return WriterCheckpoint{}, err
	}
	defer lock.file.Close()
	return inspectWriterCheckpoint(ctx, journal, lineage, "", lock, nil, nil)
}

// WriterCustody is a local cooperating-process exclusion and logical journal
// checkpoint. It is purposefully usable only by the installed read-only
// service. It cannot fence a stock writer, replica or accepted stock request.
// Open before opening an active journal, and close after the service shuts down.
type WriterCustody struct {
	mu       sync.Mutex
	lock     *writerLock
	journal  *Journal
	expected string
}

func OpenWriterCustody(ctx context.Context, path, lineage string, pin WriterCustodyPin) (*WriterCustody, error) {
	if ctx == nil || ctx.Err() != nil || !validJournalLineage(pin.CheckpointSHA256) || !validJournalLineage(lineage) || pin.LockInode == 0 || pin.JournalInode == 0 {
		return nil, ErrWriterCustodyUnavailable
	}
	lock, err := openWriterLock(path, pin.LockPath)
	if err != nil {
		return nil, err
	}
	keep := false
	defer func() {
		if !keep {
			_ = lock.file.Close()
		}
	}()
	if lock.device != pin.LockDevice || lock.inode != pin.LockInode {
		return nil, ErrWriterCheckpointMismatch
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, ErrWriterCustodyUnavailable
	}
	if device, inode, ok := writerJournalIdentity(info); !ok || device != pin.JournalDevice || inode != pin.JournalInode {
		return nil, ErrWriterCheckpointMismatch
	}
	// Never call the ordinary writable/migrating opener in custody mode.
	// Even an accidental caller cannot update intents through this connection.
	db, err := archiveOpenReadOnly(path)
	if err != nil {
		return nil, ErrWriterCustodyUnavailable
	}
	journal := &Journal{db: db, lineage: lineage, path: path, file: info}
	defer func() {
		if !keep {
			_ = journal.Close()
		}
	}()
	if !journal.overviewReadPathMatches() || !lock.current() {
		return nil, ErrWriterCheckpointMismatch
	}
	owner := &WriterCustody{lock: lock, journal: journal, expected: pin.CheckpointSHA256}
	if err := owner.Check(ctx, journal); err != nil {
		return nil, err
	}
	keep = true
	return owner, nil
}

func (w *WriterCustody) Journal() *Journal {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.journal
}

func (w *WriterCustody) Check(ctx context.Context, journal *Journal) error {
	_, err := w.CheckedCheckpoint(ctx, journal)
	return err
}

// CheckedCheckpoint returns the evidence from the actual owned query-only
// connection only after it matches the separately retained local pin. It is
// a local point-in-time observation, never permission to mutate.
func (w *WriterCustody) CheckedCheckpoint(ctx context.Context, journal *Journal) (WriterCheckpoint, error) {
	return w.checkedCheckpoint(ctx, journal, "")
}

func (w *WriterCustody) checkedCheckpoint(ctx context.Context, journal *Journal, management string) (WriterCheckpoint, error) {
	if w == nil {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if journal == nil || journal != w.journal || w.lock == nil {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	observed, err := inspectWriterCheckpoint(ctx, journal.path, journal.lineage, management, w.lock, journal.file, journal.db)
	if err != nil {
		return WriterCheckpoint{}, err
	}
	if observed.CheckpointSHA256 != w.expected {
		return WriterCheckpoint{}, ErrWriterCheckpointMismatch
	}
	return observed, nil
}

func (w *WriterCustody) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.lock == nil {
		return nil
	}
	err := errors.Join(w.journal.Close(), w.lock.file.Close())
	w.lock, w.journal = nil, nil
	return err
}

func inspectWriterCheckpoint(ctx context.Context, path, lineage, expectedManagement string, lock *writerLock, expected os.FileInfo, db *sql.DB) (WriterCheckpoint, error) {
	if ctx == nil || ctx.Err() != nil || !validJournalLineage(lineage) || !lock.current() {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	now := time.Now()
	budget := writerCheckpointBudget
	if deadline, ok := ctx.Deadline(); ok && deadline.Sub(now) < budget {
		budget = deadline.Sub(now)
	}
	if budget <= 0 {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	until := now.Add(budget)
	ctx, cancel := context.WithDeadline(ctx, until)
	defer cancel()
	path, err := archivePrivatePath(path, true)
	if err != nil {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	info, err := os.Lstat(path)
	device, inode, owned := writerJournalIdentity(info)
	if err != nil || !owned || expected != nil && !os.SameFile(expected, info) {
		return WriterCheckpoint{}, ErrWriterCheckpointMismatch
	}
	var filesystem unix.Statfs_t
	if unix.Statfs(path, &filesystem) != nil || !localWriterFilesystem(int64(filesystem.Type)) || !writerCheckpointSidecars(path) {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	if db == nil {
		db, err = archiveOpenReadOnly(path)
		if err != nil {
			return WriterCheckpoint{}, ErrWriterCustodyUnavailable
		}
		defer db.Close()
	}
	// In installed mode this is the same query-only pool later used by the
	// handler, not a different connection attached to a replacement path.
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	defer tx.Rollback()
	var app, version, queryOnly int
	var storedLineage, management string
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly) != nil || queryOnly != 1 {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	if tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != applicationID ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil || version != 3 ||
		tx.QueryRowContext(ctx, "SELECT lineage FROM journal_identity WHERE id=1").Scan(&storedLineage) != nil || storedLineage != lineage ||
		tx.QueryRowContext(ctx, "SELECT identity FROM binding WHERE id=1").Scan(&management) != nil || !validJournalLineage(management) ||
		expectedManagement != "" && expectedManagement != management {
		return WriterCheckpoint{}, ErrWriterCheckpointMismatch
	}
	h := sha256.New()
	budgetBytes := writerCheckpointMaxBytes
	for _, v := range []string{writerCheckpointFormat, lineage, management} {
		if !hashWriterField(h, v, &budgetBytes) {
			return WriterCheckpoint{}, ErrWriterCustodyUnavailable
		}
	}
	if !hashWriterSchema(ctx, tx, h, &budgetBytes) || !hashWriterSequences(ctx, tx, h, &budgetBytes) {
		return WriterCheckpoint{}, ErrWriterCheckpointMismatch
	}
	// Bound returned field sizes before scanning. NULL is distinct from an
	// empty blob. Oversized rows are counted separately and always refused.
	const intentFields = `sequence,request_id,request_hash,kind,target,expected,reason,role,
CASE WHEN length(before_json)<=2097152 THEN before_json END,
CASE WHEN length(desired_json)<=2097152 THEN desired_json END,
CASE WHEN length(dispatch_json)<=2097152 THEN dispatch_json END,
CASE WHEN length(result_json)<=2097152 THEN result_json END,state,created_at,updated_at`
	var oversized bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM intents WHERE length(before_json)>2097152 OR length(desired_json)>2097152 OR length(dispatch_json)>2097152 OR length(result_json)>2097152 UNION ALL SELECT 1 FROM audit WHERE length(observation_json)>2097152)`).Scan(&oversized) != nil || oversized {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	for _, q := range []struct {
		id, sql string
		fields  int
	}{
		{"intents", `SELECT ` + intentFields + ` FROM main.intents ORDER BY sequence LIMIT 100001`, 15},
		{"audit", `SELECT sequence,request_id,kind,recorded_at,CASE WHEN length(observation_json)<=2097152 THEN observation_json END FROM main.audit ORDER BY sequence LIMIT 100001`, 5},
	} {
		if !hashWriterField(h, q.id, &budgetBytes) || !hashWriterRows(ctx, tx, h, q.sql, q.fields, &budgetBytes) {
			return WriterCheckpoint{}, ErrWriterCustodyUnavailable
		}
	}
	var unresolved uint64
	if tx.QueryRowContext(ctx, `SELECT count(*) FROM intents WHERE state IN ('pending','unknown')`).Scan(&unresolved) != nil || unresolved > 1 || tx.Commit() != nil || !lock.current() || ctx.Err() != nil || !time.Now().Before(until) {
		return WriterCheckpoint{}, ErrWriterCustodyUnavailable
	}
	out, err := os.Lstat(path)
	if _, _, owned := writerJournalIdentity(out); err != nil || !owned || !os.SameFile(info, out) || !writerCheckpointSidecars(path) || ctx.Err() != nil || !time.Now().Before(until) {
		return WriterCheckpoint{}, ErrWriterCheckpointMismatch
	}
	return WriterCheckpoint{Format: writerCheckpointFormat, LockDevice: lock.device, LockInode: lock.inode, JournalDevice: device, JournalInode: inode, CheckpointSHA256: hex.EncodeToString(h.Sum(nil)), Unresolved: unresolved}, nil
}

func writerJournalIdentity(info os.FileInfo) (device, inode uint64, ok bool) {
	if info == nil || !info.Mode().IsRegular() || !archiveOwned(info) || info.Mode().Perm() != 0600 {
		return 0, 0, false
	}
	v, ok := info.Sys().(*syscall.Stat_t)
	if !ok || v.Nlink != 1 || v.Ino == 0 {
		return 0, 0, false
	}
	return uint64(v.Dev), uint64(v.Ino), true
}

func writerCheckpointSidecars(path string) bool {
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		info, err := os.Lstat(path + suffix)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 || !archiveOwned(info) {
			return false
		}
	}
	return true
}

// The reviewed pin includes the complete main SQLite catalog (including NULL
// SQL of implicit indexes), not merely user_version and the ordinary query
// projection. This preserves either genuine v3 CREATE spelling (fresh and
// v2 ALTER) without letting a changed definition match a retained pin.
func hashWriterSchema(ctx context.Context, tx *sql.Tx, h hash.Hash, budget *int) bool {
	var total, requiredTables int
	var oversized bool
	if tx.QueryRowContext(ctx, `SELECT count(*),
coalesce(sum(type='table' AND name=tbl_name AND name IN ('journal_identity','binding','intents','audit','sqlite_sequence')),0),
coalesce(max(length(type)>64 OR length(name)>256 OR length(tbl_name)>256 OR coalesce(length(sql)>16384,0)),0)
FROM main.sqlite_schema`).Scan(&total, &requiredTables, &oversized) != nil ||
		total < 5 || total > writerCheckpointMaxSchemaRecords || requiredTables != 5 || oversized {
		return false
	}
	return hashWriterField(h, "sqlite_schema", budget) && hashWriterRows(ctx, tx, h,
		`SELECT type,name,tbl_name,rootpage,sql FROM main.sqlite_schema ORDER BY type,name,tbl_name,rootpage,sql`, 5, budget)
}

func hashWriterSequences(ctx context.Context, tx *sql.Tx, h hash.Hash, budget *int) bool {
	var maxIntent, maxAudit int64
	if tx.QueryRowContext(ctx, `SELECT coalesce((SELECT max(sequence) FROM main.intents),0),coalesce((SELECT max(sequence) FROM main.audit),0)`).Scan(&maxIntent, &maxAudit) != nil || maxIntent < 0 || maxAudit < 0 || !hashWriterField(h, "sqlite_sequence", budget) {
		return false
	}
	// Two tables are the entire supported sequence namespace. A third row
	// is probed to reject overflow, not silently ignored. SQLite itself does
	// not protect this internal table against owner-inserted duplicates.
	rows, err := tx.QueryContext(ctx, `SELECT name,seq FROM main.sqlite_sequence ORDER BY name LIMIT 3`)
	if err != nil {
		return false
	}
	defer rows.Close()
	seenIntent, seenAudit := false, false
	var count int64
	for rows.Next() {
		var rawName, rawSequence any
		if rows.Scan(&rawName, &rawSequence) != nil {
			return false
		}
		name, nameOK := rawName.(string)
		seq, seqOK := rawSequence.(int64)
		if !nameOK || !seqOK || seq <= 0 {
			return false
		}
		switch name {
		case "intents":
			if seenIntent || seq < maxIntent {
				return false
			}
			seenIntent = true
		case "audit":
			if seenAudit || seq < maxAudit {
				return false
			}
			seenAudit = true
		default:
			return false
		}
		count++
		h.Write([]byte{4})
		if !hashWriterField(h, name, budget) || !hashWriterField(h, seq, budget) {
			return false
		}
	}
	h.Write([]byte{5})
	return rows.Err() == nil && (maxIntent == 0 || seenIntent) && (maxAudit == 0 || seenAudit) && hashWriterField(h, count, budget)
}

func hashWriterRows(ctx context.Context, tx *sql.Tx, h hash.Hash, query string, fields int, budget *int) bool {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return false
	}
	defer rows.Close()
	values, targets := make([]any, fields), make([]any, fields)
	for i := range values {
		targets[i] = &values[i]
	}
	count := 0
	for rows.Next() {
		count++
		if count > writerCheckpointMaxRows || rows.Scan(targets...) != nil {
			return false
		}
		h.Write([]byte{4}) // New row (not a field tag).
		for _, v := range values {
			if !hashWriterField(h, v, budget) {
				return false
			}
		}
	}
	h.Write([]byte{5}) // End of the table's rows.
	return rows.Err() == nil && hashWriterField(h, int64(count), budget)
}

func hashWriterField(h hash.Hash, v any, budget *int) bool {
	var header [9]byte
	var content []byte
	switch n := v.(type) {
	case nil:
		header[0] = 0
	case int64:
		header[0] = 1
		binary.BigEndian.PutUint64(header[1:], uint64(n))
	case string:
		header[0] = 2
		content = []byte(n)
	case []byte:
		header[0] = 3
		content = n
	default:
		return false
	}
	if len(content) > 2097152 || *budget < len(content)+len(header) {
		return false
	}
	*budget -= len(content) + len(header)
	if header[0] >= 2 {
		binary.BigEndian.PutUint64(header[1:], uint64(len(content)))
	}
	h.Write(header[:])
	h.Write(content)
	return true
}
