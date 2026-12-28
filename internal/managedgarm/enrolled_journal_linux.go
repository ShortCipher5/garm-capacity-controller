package managedgarm

import (
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"syscall"
)

// The managed writer is separate from the admission ledger. Its v3 journal
// must already be bound to this authenticated controller. Hold BEGIN IMMEDIATE
// across the operation so no settings intent can race the stock readbacks.
// Never initialize, migrate, bind or resolve an intent here.
type pilotJournal struct {
	db       *sql.DB
	tx       *sql.Tx
	path     string
	original os.FileInfo
	identity string
}

func (j *pilotJournal) close() {
	if j.tx != nil {
		j.tx.Rollback()
	}
	j.db.Close()
}

func (j *pilotJournal) current() bool {
	info, err := os.Lstat(j.path)
	if err != nil || !os.SameFile(j.original, info) || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == uint32(os.Geteuid()) && st.Nlink == 1
}

func lockPilotJournal(ctx context.Context, path, lineage, controller string) (*pilotJournal, error) {
	info, err := os.Lstat(path)
	if err != nil || !digest.MatchString(lineage) || !digest.MatchString(controller) {
		return nil, ErrBoundary
	}
	j := &pilotJournal{path: path, original: info}
	if !j.current() {
		return nil, ErrBoundary
	}
	loc := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=0&_txlock=immediate"}
	j.db, err = sql.Open("sqlite3", loc.String())
	if err != nil {
		return nil, ErrBoundary
	}
	j.tx, err = j.db.BeginTx(ctx, nil)
	if err != nil {
		j.close()
		return nil, ErrBoundary
	}
	var app, version, n int
	var mode, got, binding string
	q := j.tx.QueryRow
	if q("PRAGMA application_id").Scan(&app) != nil || app != 0x47434d31 || q("PRAGMA user_version").Scan(&version) != nil || version != 3 ||
		q("PRAGMA journal_mode").Scan(&mode) != nil || mode != "wal" ||
		q("SELECT lineage FROM journal_identity WHERE id=1").Scan(&got) != nil || got != lineage ||
		q("SELECT identity FROM binding WHERE id=1").Scan(&binding) != nil || binding != controller ||
		q("SELECT COUNT(*) FROM intents").Scan(&n) != nil || n != 0 ||
		q("SELECT COUNT(*) FROM audit").Scan(&n) != nil || n != 0 || !j.current() {
		j.close()
		return nil, ErrBoundary
	}
	st := info.Sys().(*syscall.Stat_t)
	j.identity = hashBytes([]byte(fmt.Sprintf("pilot-settings/v1/%s/%s/%s/%d/%d", path, lineage, binding, st.Dev, st.Ino)))
	return j, nil
}
