package admission

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestTier1HandoverChecksDirChargesWithoutLane(t *testing.T) {
	for _, phase := range []string{"prepare", "commit", "clean"} {
		t.Run(phase, func(t *testing.T) {
			ctx := t.Context()
			s, env := openDirLaneReservationStore(t)
			env.Role = Tier1RoleOperator
			env.CallerFingerprint = strings.Repeat("4", 64)
			requestID, next := strings.Repeat("d", 64), strings.Repeat("e", 64)
			charge := func() {
				t.Helper()
				if err := s.transaction(ctx, func(tx *sql.Tx) error {
					if err := initGuardedDirCatalog(tx); err != nil {
						return err
					}
					key := strings.Repeat("f", 64)
					if _, err := tx.Exec(`INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
                        VALUES(?,?,'a',1000,512,1024,1,'unknown',?,27)`, key, profilePool, time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
						return err
					}
					_, err := tx.Exec("INSERT INTO guarded_dir_charges VALUES(?,?,?,?,1,'{}')", key, key, key, key)
					return err
				}); err != nil {
					t.Fatal(err)
				}
			}
			if phase == "prepare" {
				charge()
			}
			_, _, _, err := s.PrepareActiveTier1Handover(ctx, env, requestID, 1, next)
			if phase != "prepare" {
				if err != nil {
					t.Fatal(err)
				}
				if phase == "commit" {
					// Model a pending handover written by a version that
					// only inspected lane rows. The new writer must recheck.
					charge()
				}
				env.OperationID = strings.Repeat("a", 64)
				_, _, _, err = s.CommitActiveTier1Handover(ctx, env, requestID, 2, next)
			}
			var generation int
			if e := s.db.QueryRow("SELECT generation FROM tier1_writer_authority WHERE id=1").Scan(&generation); e != nil {
				t.Fatal(e)
			}
			if phase == "clean" {
				if err != nil || generation != 2 {
					t.Fatal("clean handover failed", generation, err)
				}
			} else if !errors.Is(err, ErrTier1UnresolvedHandover) || generation != 1 {
				t.Fatal("unreleased DIR original missed", generation, err)
			}
		})
	}
}
