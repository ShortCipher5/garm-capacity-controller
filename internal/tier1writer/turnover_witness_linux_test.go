package tier1writer_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// Exercise the installed review tool against an isolated backup of the exact
// real-writer turnover fixture. Signing happens only in this test process.
func checkTurnoverWitness(t *testing.T, x *tier1writer.UnattendedFixture, receipts []tier1writer.GatewayDeleteResponse) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "turnover.db")
	if err := x.Server.Store().BackupSQLite(t.Context(), path); err != nil {
		t.Fatal("turnover backup", err)
	}
	if err := admission.RestoreSQLite(t.Context(), path, filepath.Join(dir, "disabled-restore.db")); err != nil {
		t.Fatal("restore turnover history", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	ledger := fmt.Sprintf("%x", sha256.Sum256(data))
	reviewer := filepath.Join(dir, "checkrelease")
	if log, err := exec.CommandContext(t.Context(), "go", "build", "-o", reviewer, "../../qualification/guardeddir/checkrelease").CombinedOutput(); err != nil {
		t.Fatalf("checkrelease build %s %v", log, err)
	}
	source, jobs := x.TurnoverSource()
	var items []map[string]any
	for i, j := range jobs {
		pin := x.Hosts[i%2].Template.Route
		items = append(items, map[string]any{
			"binding": map[string]any{"request_key": receipts[i].Receipt.Request.Key, "original_sha256": j.OriginalDigest,
				"owner_public_key": pin.OwnerKey, "custodian_public_key": pin.StorageKey, "checkpoint": map[string]any{"epoch": 2, "checkpoint_sha256": strings.Repeat("e", 64)}, "policy_generation": pin.PolicyGeneration, "exclusion_policy_sha256": pin.ExclusionPolicySHA256},
			"source": source.SourceID(), "repository_id": j.GitHubID, "workflow_id": j.WorkflowID, "run_id": j.RunID, "attempt": j.Attempt, "job_id": j.JobID, "runner_id": j.RunnerID})
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	revision := strings.Repeat("1", 40)
	mode := "--turnover"
	duplicate := false
	run := func(valid, alter bool) {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{"jobs": items, "snapshot_sha256": ledger, "revision": revision})
		if duplicate {
			raw = append([]byte(`{"jobs":[],`), raw[1:]...)
		}
		sig := ed25519.Sign(key, append([]byte("guarded-dir-turnover/v1\x00"), raw...))
		if alter {
			sig[0] ^= 1
		}
		file := filepath.Join(dir, "witness.json")
		if err := os.WriteFile(file, raw, 0600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.CommandContext(t.Context(), reviewer, mode, path, file, revision, hex.EncodeToString(pub), hex.EncodeToString(sig)).CombinedOutput()
		if (err == nil) != valid || valid && strings.Count(string(out), "release_sequence") != len(items) || !valid && strings.Contains(string(out), "verified") {
			t.Fatalf("valid=%v err=%v: %s", valid, err, out)
		}
	}
	run(true, false)
	all := items
	items = all[1:]
	run(false, false) // two originals can never satisfy the full gate
	mode = "--pair"
	run(true, false)
	run(false, true)
	items = all[:2]
	run(false, false) // later activity outside the trial
	items = all
	run(false, false)
	mode = "--turnover"
	run(false, true)
	duplicate = true
	run(false, false)
	duplicate = false
	originalHash := ledger
	ledger = strings.Repeat("0", 64)
	run(false, false)
	ledger = originalHash
	items[0], items[2] = items[2], items[0]
	run(false, false)
	items[0], items[2] = items[2], items[0]
	items[1]["runner_id"] = 999
	run(false, false)

	// Only alter a disposable copy, then recompute its witness digest and
	// signature. Contradictions inside the signed history must still fail.
	for _, patch := range []string{
		"json_set(payload,'$.runner_id',999)",
		"json_set(payload,'$.observed_at','2099-01-01T00:00:00Z')",
	} {
		path = filepath.Join(t.TempDir(), "altered.db")
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("sqlite3", path)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("DROP TRIGGER dir_job_no_update"); err != nil {
			db.Close()
			t.Fatal(err)
		}
		result, err := db.Exec("UPDATE guarded_dir_job_events SET payload="+patch+" WHERE request_key=?", receipts[1].Receipt.Request.Key)
		if err != nil {
			db.Close()
			t.Fatal(err)
		}
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 2 {
			t.Fatal("expected both job records", n, err)
		}
		changed, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		ledger = fmt.Sprintf("%x", sha256.Sum256(changed))
		run(false, false)
		items[1]["runner_id"] = jobs[1].RunnerID
	}
}
