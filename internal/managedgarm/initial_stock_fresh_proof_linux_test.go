package managedgarm

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"testing"
)

func TestInitialFreshStockCountsReadOnlyConsistentSnapshotIncludingWAL(t *testing.T) {
	path := filepath.Join(t.TempDir(), "stock.db")
	controller := "22222222-2222-4222-8222-222222222222"
	db, err := sql.Open("sqlite3", path+"?_journal_mode=WAL")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, err := db.Exec("CREATE TABLE controller_infos(controller_id TEXT,metadata_url TEXT,callback_url TEXT,webhook_base_url TEXT,agent_url TEXT,ca_cert_bundle BLOB,allow_insecure_garm_agent BOOLEAN,sync_garm_agent_tools BOOLEAN,id TEXT,created_at TEXT,deleted_at TEXT,garm_agent_releases_url TEXT,garm_agent_version TEXT,minimum_job_age_backoff INTEGER,cached_garm_agent_releases BLOB,cached_garm_agent_release_fetched_at TEXT); INSERT INTO controller_infos(controller_id,id,created_at,garm_agent_releases_url,minimum_job_age_backoff) VALUES(?,'11111111-1111-4111-8111-111111111111','2020-01-01T00:00:00Z','https://api.github.com/repos/cloudbase/garm-agent/releases',30)", controller); err != nil {
		t.Fatal(err)
	}
	for _, name := range initialFreshStockTables {
		if _, err := db.Exec("CREATE TABLE \"" + name + "\" (id INTEGER)"); err != nil {
			t.Fatal(err)
		}
	}
	counts, urls, invariant, err := readInitialFreshStockCounts(context.Background(), path, controller)
	if err != nil || len(counts) != 11 || !urls.blank() || !invariant.freshDefaults() {
		t.Fatal(err, counts)
	}
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), path, "11111111-1111-4111-8111-111111111111"); err == nil {
		t.Fatal("wrong controller accepted")
	}
	if _, err := db.Exec("UPDATE controller_infos SET ca_cert_bundle=?", []byte("abcd")); err != nil {
		t.Fatal(err)
	}
	_, urls, _, err = readInitialFreshStockCounts(context.Background(), path, controller)
	if err != nil || urls.CABundleSHA256 != hashBytes([]byte("abcd")) {
		t.Fatal("database CA digest mismatch", err)
	}
	if _, err := db.Exec("UPDATE controller_infos SET minimum_job_age_backoff=31"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), path, controller); err == nil {
		t.Fatal("unrelated controller defaults drift accepted")
	}
	if _, err := db.Exec("UPDATE controller_infos SET minimum_job_age_backoff=30,ca_cert_bundle=NULL"); err != nil {
		t.Fatal(err)
	}
	// Keep the writer open and its committed WAL visible. immutable=1 would
	// incorrectly ignore this newly committed stock credential row.
	if _, err := db.Exec("INSERT INTO github_credentials VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), path, controller); err == nil {
		t.Fatal("committed WAL credential not observed")
	}
	if _, err := db.Exec("INSERT INTO pools VALUES(1),(2); INSERT INTO repositories VALUES(1),(2)"); err != nil {
		t.Fatal(err)
	}
	enrolled := map[string]int64{"repositories": 2, "pools": 2, "github_credentials": 1}
	_, _, original, err := readStockCounts(context.Background(), path, controller, enrolled)
	if err != nil {
		t.Fatal(err)
	}
	cacheTime := "2020-01-02 00:00:00.066380925+00:00"
	if _, err := db.Exec("UPDATE controller_infos SET cached_garm_agent_releases=?,cached_garm_agent_release_fetched_at=?", []byte(testEnrolledStockCache), cacheTime); err != nil {
		t.Fatal(err)
	}
	_, _, normalized, err := readStockCounts(context.Background(), path, controller, enrolled)
	if err != nil || normalized != original || !normalized.freshDefaults() {
		t.Fatal("valid enrolled cache did not preserve historical invariant", err)
	}
	// Prove normalization never writes the returned cache back to the database.
	var stored []byte
	var fetched string
	if err := db.QueryRow("SELECT cached_garm_agent_releases,CAST(cached_garm_agent_release_fetched_at AS TEXT) FROM controller_infos").Scan(&stored, &fetched); err != nil || string(stored) != testEnrolledStockCache || fetched != cacheTime {
		t.Fatal("cache was modified", err)
	}
	// The native refresh stores a BLOB, not a text coercion.
	if _, err := db.Exec("UPDATE controller_infos SET cached_garm_agent_releases=CAST(? AS TEXT)", testEnrolledStockCache); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readStockCounts(context.Background(), path, controller, enrolled); err == nil {
		t.Fatal("non-native cache storage class accepted")
	}
	if _, err := db.Exec("UPDATE controller_infos SET cached_garm_agent_releases=?", []byte(testEnrolledStockCache)); err != nil {
		t.Fatal(err)
	}
	// Even with a valid cache the successor cannot waive unrelated invariants.
	if _, err := db.Exec("UPDATE controller_infos SET minimum_job_age_backoff=31"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readStockCounts(context.Background(), path, controller, enrolled); err == nil {
		t.Fatal("unrelated controller defaults drift accepted with cache")
	}
	if _, err := db.Exec("UPDATE controller_infos SET minimum_job_age_backoff=30,cached_garm_agent_releases=zeroblob(?)", maxEnrolledStockReleaseCacheBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readStockCounts(context.Background(), path, controller, enrolled); err == nil {
		t.Fatal("oversized release cache accepted")
	}
	if _, err := db.Exec("UPDATE controller_infos SET cached_garm_agent_releases=?", []byte(testEnrolledStockCache)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("INSERT INTO workflow_jobs VALUES(1)"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readStockCounts(context.Background(), path, controller, enrolled); err == nil {
		t.Fatal("enrolled site with job history accepted")
	}
	if _, err := db.Exec("DELETE FROM workflow_jobs; DELETE FROM pools; DELETE FROM repositories"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec("DELETE FROM github_credentials"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), path, controller); err == nil {
		t.Fatal("initial fresh qualification accepted autonomous cache")
	}
	if _, err := db.Exec("UPDATE controller_infos SET cached_garm_agent_releases=NULL,cached_garm_agent_release_fetched_at=NULL; DROP TABLE scale_set_jobs"); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), path, controller); err == nil {
		t.Fatal("missing native table accepted")
	}
	missing := filepath.Join(t.TempDir(), "never-created.db")
	if _, _, _, err := readInitialFreshStockCounts(context.Background(), missing, controller); err == nil {
		t.Fatal("missing database accepted")
	}
	if _, err := os.Stat(missing); !os.IsNotExist(err) {
		t.Fatal("read-only proof created DB", err)
	}
}
