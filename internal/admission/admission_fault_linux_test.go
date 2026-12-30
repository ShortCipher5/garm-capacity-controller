package admission

import (
	"database/sql"
	"errors"
	"fmt"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/mattn/go-sqlite3"
)

func TestSQLiteAdmissionStorageFaults(t *testing.T) {
	for _, boundary := range []string{
		"BEFORE INSERT ON reservations", "AFTER INSERT ON reservations",
		"BEFORE INSERT ON audit", "AFTER INSERT ON audit", "commit", "success",
	} {
		t.Run(boundary, func(t *testing.T) {
			ctx := t.Context()
			s := sqliteFixtureStore(t, fixture(time.Now()), true)
			reserveDispatch(t, s, "prior")
			if err := s.RecordState(ctx, "prior", "unknown"); err != nil {
				t.Fatal(err)
			}
			before := sqliteSnapshot(t, s)
			switch boundary {
			case "success":
			case "commit":
				// Veto the actual COMMIT on this store's single connection.
				conn, err := s.db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				err = conn.Raw(func(driver any) error {
					driver.(*sqlite3.SQLiteConn).RegisterCommitHook(func() int { return 1 })
					return nil
				})
				if closeErr := conn.Close(); err != nil || closeErr != nil {
					t.Fatal(err, closeErr)
				}
			default:
				// A real SQLITE_FULL confined to this disposable database.
				// The extra write must allocate more than all free pages.
				if _, err := s.db.Exec("CREATE TABLE fill(payload BLOB)"); err != nil {
					t.Fatal(err)
				}
				var pages, size, limit int64
				if err := s.db.QueryRow("SELECT page_count,page_size FROM pragma_page_count,pragma_page_size").Scan(&pages, &size); err != nil {
					t.Fatal(err)
				}
				if err := s.db.QueryRow(fmt.Sprintf("PRAGMA max_page_count=%d", pages+8)).Scan(&limit); err != nil || limit != pages+8 {
					t.Fatal(limit, err)
				}
				sql := fmt.Sprintf("CREATE TEMP TRIGGER inject_full %s BEGIN INSERT INTO fill VALUES(zeroblob(%d)); END", boundary, (limit+1)*size)
				if _, err := s.db.Exec(sql); err != nil {
					t.Fatal(err)
				}
			}
			r := request("next")
			got, err := s.Admit(ctx, r)
			var failure sqlite3.Error
			switch boundary {
			case "success":
				if err != nil || got.Replay || got.Reservation.Request != r {
					t.Fatal(got, err)
				}
			case "commit":
				if !errors.Is(err, ErrUncertain) || got != (Decision{}) || !s.poisoned.Load() {
					t.Fatal(got, err)
				}
			default:
				if !errors.As(err, &failure) || failure.Code != sqlite3.ErrFull || got != (Decision{}) {
					t.Fatal(got, err)
				}
			}
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			reopened, err := OpenSQLite(s.path, Config{})
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			after := sqliteSnapshot(t, reopened)
			if boundary == "success" {
				want := Resources{CPU: 2000, RAM: 4096, Runners: 2}
				if after.Allocated.Global != want || after.Allocated.Hosts[r.Host] != want ||
					after.Allocated.Pools[r.Pool] != want || len(after.Reservations) != 2 ||
					after.Reservations["prior"] != before.Reservations["prior"] ||
					after.Reservations[r.Key].Request != r || after.Reservations[r.Key].State != "creating" ||
					after.Audit[0].Kind != "reserved" || after.Audit[0].RequestKey != r.Key ||
					!reflect.DeepEqual(after.Audit[1:], before.Audit) {
					t.Fatal("partial committed receipt", after)
				}
			} else if !reflect.DeepEqual(before.Reservations, after.Reservations) ||
				!reflect.DeepEqual(before.Audit, after.Audit) || !reflect.DeepEqual(before.Allocated, after.Allocated) {
				t.Fatal("failed write changed obligations or journal", after)
			}
		})
	}
}

func TestSQLiteReportingSnapshotCheckpointPressure(t *testing.T) {
	for _, pinned := range []bool{false, true} {
		t.Run(fmt.Sprintf("pinned=%t", pinned), func(t *testing.T) {
			ctx := t.Context()
			const count = 32
			cfg := fixture(time.Now())
			cfg.Global = Resources{CPU: 1000 * count, RAM: 2048 * count, Runners: count}
			host, pool := cfg.Hosts["a"], cfg.Pools["app"]
			host.Budget, pool.Budget = cfg.Global, cfg.Global
			cfg.Hosts["a"], cfg.Pools["app"] = host, pool
			s := sqliteFixtureStore(t, cfg, true)
			checkpoint := func(mode string) (int, int) {
				t.Helper()
				var busy, frames, copied int
				if err := s.db.QueryRow("PRAGMA wal_checkpoint(" + mode + ")").Scan(&busy, &frames, &copied); err != nil || busy != 0 {
					t.Fatal(mode, busy, err)
				}
				return frames, copied
			}
			checkpoint("TRUNCATE")
			if _, err := s.db.Exec("PRAGMA wal_autocheckpoint=1"); err != nil {
				t.Fatal(err)
			}
			var elapsed, slowest time.Duration
			var frames, copied int
			var growth int64
			write := func(reader *sql.Tx) error {
				read := func() error {
					if reader != nil {
						var n int
						if err := reader.QueryRow("SELECT count(*) FROM audit WHERE kind='reserved'").Scan(&n); err != nil || n != 0 {
							return fmt.Errorf("report snapshot changed (%d): %v", n, err)
						}
					}
					return nil
				}
				if err := read(); err != nil {
					return err
				}
				for i := range count {
					start := time.Now()
					if _, err := s.Admit(ctx, request(fmt.Sprintf("held-%d", i))); err != nil {
						return err
					}
					duration := time.Since(start)
					elapsed += duration
					slowest = max(slowest, duration)
				}
				frames, copied = checkpoint("PASSIVE")
				file, err := os.Stat(s.path + "-wal")
				if err != nil {
					return err
				}
				growth = file.Size()
				return read()
			}
			var err error
			if pinned {
				err = s.readTransaction(ctx, write)
			} else {
				err = write(nil)
			}
			t.Logf("pinned=%t writes=%d wal_growth_bytes=%d frames=%d copied=%d mean=%v max=%v", pinned, count, growth, frames, copied, elapsed/count, slowest)
			if err != nil || growth <= 0 || (frames > copied) != pinned {
				t.Fatal("unexpected checkpoint pressure", err)
			}
			if frames, copied := checkpoint("TRUNCATE"); frames != 0 || copied != 0 {
				t.Fatal("checkpoint remained pinned", frames, copied)
			}
			state := sqliteSnapshot(t, s)
			if len(state.Reservations) != count || state.Allocated.Global != cfg.Global ||
				state.Allocated.Hosts["a"] != cfg.Global || state.Allocated.Pools["app"] != cfg.Global {
				t.Fatal("lost charge", state.Allocated)
			}
			for i := range count {
				r := request(fmt.Sprintf("held-%d", i))
				event := state.Audit[count-1-i]
				if state.Reservations[r.Key].Request != r || event.Kind != "reserved" || event.RequestKey != r.Key {
					t.Fatal("incomplete receipt", i)
				}
			}
		})
	}
}
