package demandrepair

import (
	"context"
	"github.com/mattn/go-sqlite3"
	"strings"
	"testing"
	"time"
)

func TestCIAcceptResolvedMetadataGuard(t *testing.T) {
	for _, failure := range []string{"", "expired before", "expired before commit", "clock regress before commit", "monotonic missing", "revocation during write", "changed audience", "changed subject", "changed workflow", "changed sha pin", "wrong garm ID", "wrong file ID", "wrong byte size", "cancel before commit", "lease extends past signed expiry"} {
		t.Run(failure, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now()
			tick := func(after time.Duration) ciArtifactTick { v := now.Add(after); return ciArtifactTick{v.UTC(), v} }
			jwt, receipt := ciReceiptFixture(now, 301, 401, "one")
			scope := receipt.Job.Attempt
			caller := receipt.Caller
			repo := CIRepository{Repository{GarmID: "caller", Host: "github.com", Owner: "Org", Name: "Repo"}, caller.RepositoryID}
			e := ciOIDCEnrollment{Repo: repo, OwnerID: 42, Audience: "garm:metadata", Subject: "repo:Org/Repo:ref:refs/heads/main"}
			resolved := ciResolvedWorkflowEvidence{
				sourceID: scope.Source, garmID: repo.GarmID, repositoryID: scope.RepositoryID, ownerID: e.OwnerID, workflowID: scope.WorkflowID, runID: scope.RunID,
				attempt: scope.Attempt, jobID: receipt.Job.JobID, checkRunID: receipt.CheckRunID,
				caller:   ciImmutableWorkflowFile{caller.RepositoryID, caller.Locator, 5, caller.Digest},
				verified: jwt, observedAt: now.UTC(), validUntil: now.UTC().Add(10 * time.Second), enrollment: e, observedTick: tick(0),
			}
			cfg := ciMetadataEnrollmentConfig{SourceID: scope.Source, WorkflowID: scope.WorkflowID, OIDC: e,
				Files: []ciWorkflowFilePin{{Repository: repo, Path: caller.Locator.path, Commit: caller.Locator.commit}}}
			switch failure {
			case "changed audience":
				cfg.OIDC.Audience = "other"
			case "changed subject":
				cfg.OIDC.Subject = "other"
			case "changed workflow":
				cfg.WorkflowID++
			case "changed sha pin":
				cfg.Files[0].Commit = strings.Repeat("2", 40)
			case "wrong garm ID":
				resolved.garmID = "another"
			case "wrong file ID":
				resolved.caller.repositoryID++
			case "wrong byte size":
				resolved.caller.size = ciMaxWorkflowBytes + 1
			case "monotonic missing":
				resolved.observedTick.monotonic = now.Round(0)
			case "lease extends past signed expiry":
				resolved.verified.expires = now.Add(5 * time.Second)
			}
			gate := new(ciMetadataEnrollment)
			if err := gate.replace(cfg); err != nil {
				t.Fatal(err)
			}
			st, err := initializeCIMetadataReceiptStore(ctx, ciReceiptTestPath(t))
			if err != nil {
				t.Fatal(err)
			}
			defer st.close()
			calls := 0
			clock := func() ciArtifactTick {
				calls++
				switch failure {
				case "expired before":
					return tick(10 * time.Second)
				case "expired before commit":
					if calls == 2 {
						return tick(10 * time.Second)
					}
				case "clock regress before commit":
					if calls == 2 {
						return tick(-1 * time.Nanosecond)
					}
				case "cancel before commit":
					if calls == 2 {
						cancel()
					}
				}
				return tick(0)
			}
			if failure == "revocation during write" {
				// The hook is in the actual INSERT transaction, between initial and final
				// authorization. Register the owner test hook on this SQLite connection only.
				if err := ciInstallRevokeOnInsert(ctx, st, gate); err != nil {
					t.Fatal(err)
				}
			}
			added, err := st.acceptResolvedAt(ctx, gate, resolved, clock)
			if failure == "" {
				if !added || err != nil {
					t.Fatalf("valid handoff failed %t %v", added, err)
				}
				if got, err := st.lookup(ctx, now.UTC(), receipt.Job); err != nil || got.Caller.Digest != caller.Digest ||
					got.EnrollmentBinding != ciMetadataEnrollmentBinding(resolved.sourceID, resolved.workflowID, e) {
					t.Fatal("receipt and current enrollment binding were not persisted", err)
				}
				var storedExpiry int64
				if err := st.db.QueryRow("SELECT expires FROM replays").Scan(&storedExpiry); err != nil || storedExpiry != jwt.expires.UnixNano() {
					t.Fatal("short lease replaced full replay retention", err)
				}
				gate.revoke()
				if ok, err := st.acceptResolvedAt(ctx, gate, resolved, clock); ok || err != ErrObservation {
					t.Fatal("revoked exact duplicate was acknowledged")
				}
			} else {
				if added || err != ErrObservation {
					t.Fatalf("invalid handoff result %t %v", added, err)
				}
				for _, table := range []string{"jobs", "metadata", "replays"} {
					var count int
					if err := st.db.QueryRow("SELECT count(*) FROM " + table).Scan(&count); err != nil || count != 0 {
						t.Fatalf("%s persists after failure: %d %v", table, count, err)
					}
				}
			}
		})
	}
}

func ciInstallRevokeOnInsert(ctx context.Context, st *ciMetadataReceiptStore, gate *ciMetadataEnrollment) error {
	c, err := st.db.Conn(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Raw(func(driver any) error {
		sqlite, ok := driver.(*sqlite3.SQLiteConn)
		if !ok {
			return ErrObservation
		}
		return sqlite.RegisterFunc("test_revoke", func() int { gate.revoke(); return 0 }, false)
	}); err != nil {
		return err
	}
	// TEMP confines the hook to this connection and avoids trusted_schema=OFF
	// restrictions on function calls in persisted, untrusted schemas.
	_, err = c.ExecContext(ctx, "CREATE TEMP TRIGGER revoke_after_insert AFTER INSERT ON replays BEGIN SELECT test_revoke(); END")
	return err
}
