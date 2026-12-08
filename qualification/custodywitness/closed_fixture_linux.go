package custodywitness

import (
	"context"
	"database/sql"
	"net/url"
	"os"
	"path/filepath"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// ReadClosedFixture reads a deliberately offline, checkpointed disposable
// SQLite fixture with no sidecars. Immutable mode must never be used against a
// live or incompletely copied store: SQLite then relies on the parent test to
// keep both stores closed and not replace them while a read is in flight.
func ReadClosedFixture(ctx context.Context, path string, read func(*sql.Tx) error) error {
	if ctx == nil || ctx.Err() != nil || read == nil || !filepath.IsAbs(path) ||
		filepath.Clean(path) != path || filepath.Dir(path) == "/" {
		return ErrWitness
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	parent := filepath.Dir(path)
	dir, err := os.Lstat(parent)
	if err != nil || !private(dir, true) {
		return ErrWitness
	}
	file, err := os.Lstat(path)
	if err != nil || !private(file, false) || file.Size() <= 0 {
		return ErrWitness
	}
	noSidecars := func() bool {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
				return false
			}
		}
		return true
	}
	if !noSidecars() {
		return ErrWitness
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1&_query_only=true&_txlock=deferred"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return ErrWitness
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return ErrWitness
	}
	defer tx.Rollback()
	var queryOnly int
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly) != nil || queryOnly != 1 ||
		read(tx) != nil || tx.Rollback() != nil || ctx.Err() != nil || !noSidecars() {
		return ErrWitness
	}
	newDir, err := os.Lstat(parent)
	if err != nil || !private(newDir, true) || !os.SameFile(dir, newDir) {
		return ErrWitness
	}
	newFile, err := os.Lstat(path)
	if err != nil || !private(newFile, false) || !os.SameFile(file, newFile) ||
		file.Size() != newFile.Size() || file.ModTime() != newFile.ModTime() {
		return ErrWitness
	}
	return nil
}
