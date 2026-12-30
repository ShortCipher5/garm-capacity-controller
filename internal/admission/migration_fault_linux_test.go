package admission

import (
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func migrationFixtureTx(t *testing.T, path string, fn func(*sql.Tx)) {
	t.Helper()
	db, err := sql.Open("sqlite3", path+"?mode=rw&_foreign_keys=on&_txlock=immediate")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	fn(tx)
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

type migrationImage struct {
	app, version                            int
	catalog, policy, reservations, inv, log string
}

// Inspect via raw SQLite before a retry could finish a partial migration.
func migrationBeforeReopen(t *testing.T, path string) (out migrationImage) {
	migrationFixtureTx(t, path, func(tx *sql.Tx) {
		if err := tx.QueryRow(`SELECT
 (SELECT application_id FROM pragma_application_id),
 (SELECT user_version FROM pragma_user_version),
 (SELECT json_group_array(json_array(type,name,tbl_name,sql) ORDER BY type,name) FROM sqlite_schema),
 (SELECT json_array(hex(config),ready,epoch,nonce,began_at) FROM metadata WHERE id=1),
 (SELECT json_group_array(json_array(request_key,pool,host,cpu,ram,runners,state,created_at) ORDER BY request_key) FROM reservations),
 (SELECT json_group_array(json_array(host,resource_id,pool,reservation_key,cpu,ram,runners,state) ORDER BY host,resource_id) FROM inventory),
 (SELECT json_group_array(json_array(sequence,kind,request_key,recorded_at) ORDER BY sequence) FROM audit)`).
			Scan(&out.app, &out.version, &out.catalog, &out.policy, &out.reservations, &out.inv, &out.log); err != nil {
			t.Fatal(err)
		}
	})
	return out
}

// Each ordinary interruption starts from an independent v1 ledger. The
// explicit Tier 1 transition instead starts from a separate active v32.
func TestSQLiteMigrationRollbackBoundaries(t *testing.T) {
	ctx := t.Context()
	when := time.Now().UTC()
	config, err := json.Marshal(fixture(when))
	if err != nil {
		t.Fatal(err)
	}
	for version := 2; version <= sqliteTier1ActiveVersion; version++ {
		t.Run(fmt.Sprintf("v%d", version), func(t *testing.T) {
			active := version == sqliteTier1ActiveVersion
			event := fmt.Sprintf("schema_migrated_v%d", version)
			path, identity := filepath.Join(sqliteBackupDir(t), "legacy.db"), ""
			if active {
				path, identity = runtimeFixture(t)
				event = tier1ActiveMigrationAudit
				s, err := OpenRuntimeSQLite(path, identity)
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				reconcileSQLite(t, s, nil)
				reserveDispatch(t, s, "unresolved")
				if err := s.RecordState(ctx, "unresolved", "unknown"); err != nil {
					t.Fatal(err)
				}
				reconcileSQLite(t, s, []InventoryResource{resource("stray", "", 500, 512)})
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			} else if err := os.WriteFile(path, nil, 0600); err != nil {
				t.Fatal(err)
			}
			exec := func(tx *sql.Tx, query string, args ...any) {
				t.Helper()
				if _, err := tx.Exec(query, args...); err != nil {
					t.Fatal(err)
				}
			}
			migrationFixtureTx(t, path, func(tx *sql.Tx) {
				if !active {
					exec(tx, sqliteSchema)
					exec(tx, "INSERT INTO metadata VALUES(1,?,0,0,'','')", config)
					exec(tx, "INSERT INTO reservations VALUES('unresolved','app','a',1000,2048,1,'unknown',?)", when.Format(time.RFC3339Nano))
					exec(tx, "INSERT INTO inventory VALUES('a','stray','app',NULL,500,512,1,'idle')")
					if err := sqliteAudit(tx, "reserved", "unresolved", when); err != nil {
						t.Fatal(err)
					}
				}
				exec(tx, fmt.Sprintf(`CREATE TRIGGER interrupt_migration AFTER INSERT ON audit
WHEN NEW.kind='%s' BEGIN SELECT RAISE(ABORT,'migration interrupted'); END`, event))
			})
			before := migrationBeforeReopen(t, path)
			if before.app != 0x47434331 || active && before.version != sqliteCurrentVersion || !active && before.version != 1 {
				t.Fatal("unexpected starting schema")
			}
			if active {
				if err := MigrateActiveTier1SQLite(ctx, path, identity); !errors.Is(err, ErrTier1ActiveMigration) {
					t.Fatal("interrupted active migration succeeded", err)
				}
			} else if s, err := OpenSQLite(path, Config{}); s != nil || err == nil || err.Error() != "migration interrupted" {
				if s != nil {
					s.Close()
				}
				t.Fatal("did not reach injected audit failure", err)
			}
			if after := migrationBeforeReopen(t, path); after != before {
				t.Fatal("rollback diverged from original schema, policy, obligations or audit")
			}
			migrationFixtureTx(t, path, func(tx *sql.Tx) { exec(tx, "DROP TRIGGER interrupt_migration") })
			var s *SQLiteStore
			var err error
			want := sqliteCurrentVersion
			if active {
				want = sqliteTier1ActiveVersion
				if err := MigrateActiveTier1SQLite(ctx, path, identity); err != nil {
					t.Fatal(err)
				}
				s, err = OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
			} else {
				s, err = OpenSQLite(path, Config{})
			}
			if err != nil {
				t.Fatal(err)
			}
			defer s.Close()
			state := sqliteSnapshot(t, s)
			total := Resources{CPU: 1500, RAM: 2560, Runners: 2}
			if state.Reservations["unresolved"].State != "unknown" || state.Allocated.Global != total ||
				state.Allocated.Hosts["a"] != total || state.Allocated.Pools["app"] != total {
				t.Fatal("retry changed unresolved charges", state.Allocated)
			}
			migrationFixtureTx(t, path, func(tx *sql.Tx) {
				var got, n int
				if err := tx.QueryRow("SELECT user_version,(SELECT count(*) FROM audit WHERE kind=?) FROM pragma_user_version", event).Scan(&got, &n); err != nil || got != want || n != 1 {
					t.Fatal("migration retry receipt", got, n, err)
				}
			})
		})
	}
}
