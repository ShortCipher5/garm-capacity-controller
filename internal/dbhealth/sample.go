// Package dbhealth records process-local pressure without retaining SQL or identity.
package dbhealth

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/mattn/go-sqlite3"
)

type Values map[string]int64
type Timing struct {
	mu                                              sync.Mutex
	first                                           time.Time
	readers, busy, attempts, writes, wait, duration int64
}

func (t *Timing) Reader() func() {
	t.mu.Lock()
	if t.readers == 0 {
		t.first = time.Now()
	}
	t.readers++
	t.mu.Unlock()
	return func() { t.mu.Lock(); t.readers--; t.mu.Unlock() }
}
func (t *Timing) Error(err error) {
	var e sqlite3.Error
	if errors.As(err, &e) && (e.Code == sqlite3.ErrBusy || e.Code == sqlite3.ErrLocked) {
		t.mu.Lock()
		t.busy++
		t.mu.Unlock()
	}
}
func (t *Timing) Begin(start time.Time, ok bool) func() {
	at := time.Now()
	t.mu.Lock()
	t.attempts++
	t.wait += at.Sub(start).Microseconds()
	t.mu.Unlock()
	return func() {
		if ok {
			d := time.Since(at)
			t.mu.Lock()
			t.writes++
			t.duration += d.Microseconds()
			t.mu.Unlock()
		}
	}
}
func (t *Timing) Writes(v Values) {
	t.mu.Lock()
	defer t.mu.Unlock()
	v["busy_total"] = t.busy
	v["attempts_total"] = t.attempts
	v["wait_us_total"] = t.wait
	v["writes_total"] = t.writes
	v["duration_us_total"] = t.duration
}

func (t *Timing) Sample(ctx context.Context, path string, db *sql.DB) Values {
	v := Values{}
	t.mu.Lock()
	v["readers"] = t.readers
	v["continuous_read_seconds"] = 0
	if t.readers > 0 {
		v["continuous_read_seconds"] = int64(time.Since(t.first) / time.Second)
	}
	t.mu.Unlock()
	for suffix, key := range map[string]string{"": "database_bytes", "-wal": "wal_bytes", "-shm": "shm_bytes"} {
		f, e := os.Lstat(path + suffix)
		if e == nil && f.Mode().IsRegular() {
			v[key] = f.Size()
		} else if suffix != "" && os.IsNotExist(e) {
			v[key] = 0
		} else {
			return v
		}
	}
	var st syscall.Statfs_t
	if syscall.Statfs(path, &st) == nil {
		v["available_bytes"] = int64(st.Bavail) * int64(st.Bsize)
	}
	ctx, cancel := context.WithTimeout(ctx, 250*time.Millisecond)
	defer cancel()
	conn, e := db.Conn(ctx)
	if e != nil {
		return v
	}
	defer conn.Close()
	for k, q := range map[string]string{"pages": "PRAGMA main.page_count", "free_pages": "PRAGMA main.freelist_count"} {
		var n int64
		if conn.QueryRowContext(ctx, q).Scan(&n) == nil {
			v[k] = n
		}
	}
	var mode string
	if conn.QueryRowContext(ctx, "PRAGMA main.journal_mode").Scan(&mode) == nil {
		v["wal_mode"] = 0
		if mode == "wal" {
			v["wal_mode"] = 1
			var busy, frames, copied int64
			if supportsNoop(ctx, conn) && conn.QueryRowContext(ctx, noop).Scan(&busy, &frames, &copied) == nil && busy == 0 && frames >= copied && copied >= 0 {
				v["wal_frames"] = frames
				v["copied_frames"] = copied
			}
		}
	}
	return v
}

// Older SQLite silently treats unrecognized modes as PASSIVE. Require the
// actual NOOP opcode on this connection before asking for frame counts.
const noop = "PRAGMA main.wal_checkpoint(NOOP)"

func supportsNoop(ctx context.Context, c *sql.Conn) bool {
	rows, err := c.QueryContext(ctx, "EXPLAIN "+noop)
	if err != nil {
		return false
	}
	defer rows.Close()
	found := false
	for rows.Next() {
		var addr, p1, p2, p3, p5 int
		var op string
		var p4, comment any
		if rows.Scan(&addr, &op, &p1, &p2, &p3, &p4, &p5, &comment) != nil {
			return false
		}
		if op == "Checkpoint" {
			if p2 != -1 {
				return false
			}
			found = true
		}
	}
	return found && rows.Err() == nil
}
