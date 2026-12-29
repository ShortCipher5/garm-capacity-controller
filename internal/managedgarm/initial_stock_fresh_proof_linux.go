package managedgarm

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// Stock v0.2.2 gates authenticated collection APIs until controller URLs are
// set. Before this one narrow mutation, inspect the exact running stock's
// mounted, open SQLite file read-only. This is not a substitute for the actual
// authenticated collection and provider list checks performed after URL setup.
var initialFreshStockTables = []string{"repositories", "pools", "instances", "workflow_jobs", "forge_instances", "scale_set_jobs", "github_credentials", "gitea_credentials", "organizations", "enterprises", "scale_sets"}

const initialFreshStockProofVersion = "managed-fresh-stock-proof/v1"

type initialStockFileIdentity struct{ Device, Inode uint64 }
type initialStockDBURLState struct {
	MetadataURL, CallbackURL, WebhookURL, AgentURL string
	CABundleBytes                                  int64
	CABundleSHA256                                 string
	AllowInsecureAgent, SyncAgentTools             bool
}

func (s initialStockDBURLState) blank() bool {
	return s.MetadataURL == "" && s.CallbackURL == "" && s.WebhookURL == "" && s.AgentURL == "" && s.CABundleBytes == 0 && s.CABundleSHA256 == hashBytes(nil) && !s.AllowInsecureAgent && !s.SyncAgentTools
}
func (s initialStockDBURLState) matches(r initialControllerURLReview, ca []byte) bool {
	return s.MetadataURL == r.MetadataURL && s.CallbackURL == r.CallbackURL && s.WebhookURL == r.WebhookURL && s.AgentURL == r.AgentURL && s.CABundleBytes == int64(len(ca)) && s.CABundleSHA256 == hashBytes(ca) && !s.AllowInsecureAgent && !s.SyncAgentTools
}

const initialStockDefaultReleasesURL = "https://api.github.com/repos/cloudbase/garm-agent/releases"

type initialStockControllerInvariant struct {
	RowID, CreatedAt, DeletedAt                 string
	GARMAgentReleasesURL, GARMAgentVersion      string
	MinimumJobAgeBackoff                        int64
	CachedReleaseBytes                          int64
	CachedReleaseSHA256, CachedReleaseFetchedAt string
}

func (s initialStockControllerInvariant) freshDefaults() bool {
	return stockUUID(s.RowID) && s.CreatedAt != "" && s.DeletedAt == "" && s.GARMAgentReleasesURL == initialStockDefaultReleasesURL && s.GARMAgentVersion == "" && s.MinimumJobAgeBackoff == 30 && s.CachedReleaseBytes == 0 && s.CachedReleaseSHA256 == hashBytes(nil) && s.CachedReleaseFetchedAt == ""
}

type initialFreshStockProof struct {
	Version                 string                              `json:"version"`
	Generation              initialControllerURLGeneration      `json:"generation"`
	StockDatabase           initialStockFileIdentity            `json:"stock_database"`
	ControllerInvariant     initialStockControllerInvariant     `json:"controller_invariant"`
	ControllerURLState      initialStockDBURLState              `json:"controller_url_state"`
	ControllerUUID          string                              `json:"controller_uuid"`
	Counts                  map[string]int64                    `json:"counts"`
	ProviderEmptyBaseSHA256 string                              `json:"provider_empty_base_sha256"`
	StockConfiguration      map[string]initialStockFileIdentity `json:"stock_configuration"`
}

func initialFreshProofDigest(proof initialFreshStockProof) (string, error) {
	if proof.Version != initialFreshStockProofVersion || proof.ControllerUUID != proof.Generation.ControllerUUID || !stockUUID(proof.ControllerUUID) || !digest.MatchString(proof.ProviderEmptyBaseSHA256) || proof.StockDatabase.Inode == 0 || !proof.ControllerInvariant.freshDefaults() || len(proof.Counts) != len(initialFreshStockTables) || len(proof.StockConfiguration) != 3 {
		return "", ErrBoundary
	}
	for _, table := range initialFreshStockTables {
		count, ok := proof.Counts[table]
		if !ok || count != 0 {
			return "", ErrBoundary
		}
	}
	for _, name := range []string{"garm.toml", "api-cert.pem", "api-key.pem"} {
		id, ok := proof.StockConfiguration[name]
		if !ok || id.Inode == 0 {
			return "", ErrBoundary
		}
	}
	raw, err := json.Marshal(proof)
	if err != nil {
		return "", ErrBoundary
	}
	return hashBytes(raw), nil
}

// Read only fixed tables, never a caller-selected SQL expression or secret
// column. mode=ro and verified query_only are both required. Do NOT use
// immutable=1: it can ignore an active WAL and hide committed stock rows.
// One bounded read transaction observes a consistent snapshot of all counts.
func readInitialFreshStockCounts(ctx context.Context, path, controller string) (map[string]int64, initialStockDBURLState, initialStockControllerInvariant, error) {
	return readStockCounts(ctx, path, controller, nil)
}

// The post-enrollment profile is selected internally, never by a CLI count.
func readStockCounts(ctx context.Context, path, controller string, expected map[string]int64) (map[string]int64, initialStockDBURLState, initialStockControllerInvariant, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || !stockUUID(controller) {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	dsn := (&url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_query_only=1&_busy_timeout=1000"}).String()
	db, err := sql.Open("sqlite3", dsn)
	if err != nil {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(0)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	defer tx.Rollback()
	var readOnly int
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&readOnly) != nil || readOnly != 1 {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	rows, err := tx.QueryContext(ctx, "SELECT CAST(controller_id AS TEXT), COALESCE(metadata_url, ''), COALESCE(callback_url, ''), COALESCE(webhook_base_url, ''), COALESCE(agent_url, ''), COALESCE(ca_cert_bundle, X''), COALESCE(allow_insecure_garm_agent,0), COALESCE(sync_garm_agent_tools,0), CAST(id AS TEXT), CAST(created_at AS TEXT), COALESCE(CAST(deleted_at AS TEXT), ''), COALESCE(garm_agent_releases_url, ''), COALESCE(garm_agent_version, ''), COALESCE(minimum_job_age_backoff,0), typeof(cached_garm_agent_releases), length(CAST(COALESCE(cached_garm_agent_releases,X'') AS BLOB)), CASE WHEN length(CAST(COALESCE(cached_garm_agent_releases,X'') AS BLOB)) <= ? THEN COALESCE(cached_garm_agent_releases,X'') ELSE X'' END, CASE WHEN length(COALESCE(CAST(cached_garm_agent_release_fetched_at AS TEXT), '')) <= 128 THEN COALESCE(CAST(cached_garm_agent_release_fetched_at AS TEXT), '') ELSE 'invalid' END FROM controller_infos LIMIT 2", maxEnrolledStockReleaseCacheBytes)
	if err != nil {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	var got string
	var urls initialStockDBURLState
	var invariant initialStockControllerInvariant
	var ca, index []byte
	var indexBytes int64
	var indexType string
	count := 0
	for rows.Next() {
		if rows.Scan(&got, &urls.MetadataURL, &urls.CallbackURL, &urls.WebhookURL, &urls.AgentURL, &ca, &urls.AllowInsecureAgent, &urls.SyncAgentTools, &invariant.RowID, &invariant.CreatedAt, &invariant.DeletedAt, &invariant.GARMAgentReleasesURL, &invariant.GARMAgentVersion, &invariant.MinimumJobAgeBackoff, &indexType, &indexBytes, &index, &invariant.CachedReleaseFetchedAt) != nil || got != controller {
			rows.Close()
			return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
		}
		count++
	}
	if rows.Err() != nil || rows.Close() != nil || count != 1 {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	urls.CABundleBytes = int64(len(ca))
	urls.CABundleSHA256 = hashBytes(ca)
	// Native v0.2.2 UpdateCachedGARMAgentReleases stores the []byte index
	// directly via the update map; a populated value is a SQLite BLOB.
	if indexBytes != int64(len(index)) || indexBytes > maxEnrolledStockReleaseCacheBytes ||
		indexBytes > 0 && indexType != "blob" {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	invariant.CachedReleaseBytes = indexBytes
	invariant.CachedReleaseSHA256 = hashBytes(index)
	if !invariant.freshDefaults() {
		// Only the exact internal enrolled successor profile may observe stock's
		// autonomous release-index refresh. Normalize its cache fields solely
		// for comparison with the signed, empty historical commitment.
		if !reflect.DeepEqual(expected, map[string]int64{"repositories": 2, "pools": 2, "github_credentials": 1}) {
			return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
		}
		invariant, err = historicalEnrolledStockInvariant(invariant, index, time.Now())
		if err != nil {
			return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
		}
	}
	counts := map[string]int64{}
	for _, name := range initialFreshStockTables {
		var tableType string
		if tx.QueryRowContext(ctx, "SELECT type FROM sqlite_master WHERE name=?", name).Scan(&tableType) != nil || tableType != "table" {
			return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
		}
		var found int64
		if tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM \""+name+"\"").Scan(&found) != nil || found != expected[name] {
			return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
		}
		counts[name] = found
	}
	if tx.Commit() != nil {
		return nil, initialStockDBURLState{}, initialStockControllerInvariant{}, ErrBoundary
	}
	return counts, urls, invariant, nil
}
func initialStockFileInfo(path string) (os.FileInfo, initialStockFileIdentity, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return nil, initialStockFileIdentity{}, ErrBoundary
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 65530 || st.Nlink != 1 {
		return nil, initialStockFileIdentity{}, ErrBoundary
	}
	return info, initialStockFileIdentity{Device: uint64(st.Dev), Inode: st.Ino}, nil
}
func initialStockOpenDB(pid int, expected os.FileInfo) error {
	d, err := os.Open(fmt.Sprintf("/proc/%d/fd", pid))
	if err != nil {
		return ErrBoundary
	}
	defer d.Close()
	rows, err := d.ReadDir(4097)
	if err != nil || len(rows) == 0 || len(rows) > 4096 {
		return ErrBoundary
	}
	for _, row := range rows {
		info, err := os.Stat(filepath.Join(d.Name(), row.Name()))
		if err == nil && os.SameFile(info, expected) {
			return nil
		}
	}
	return ErrBoundary
}
func initialStockSourceIdentity(spec Specification, g initialControllerURLGeneration) (string, initialStockFileIdentity, string, map[string]initialStockFileIdentity, error) {
	parent := filepath.Dir(spec.AdminSecretDirectory)
	hostDB := filepath.Join(parent, "garm-state", "garm.db")
	mountedDB := fmt.Sprintf("/proc/%d/root/var/lib/garm/garm.db", g.PIDs[0])
	hostInfo, dbID, err := initialStockFileInfo(hostDB)
	if err != nil {
		return "", initialStockFileIdentity{}, "", nil, ErrBoundary
	}
	guestInfo, guestID, err := initialStockFileInfo(mountedDB)
	if err != nil || guestID != dbID || !os.SameFile(hostInfo, guestInfo) || initialStockOpenDB(g.PIDs[0], hostInfo) != nil {
		return "", initialStockFileIdentity{}, "", nil, ErrBoundary
	}
	hostConfig := filepath.Join(parent, "garm-config")
	mountedConfig := fmt.Sprintf("/proc/%d/root/etc/garm", g.PIDs[0])
	_, baseDigest, err := initialReadBase(hostConfig)
	if err != nil {
		return "", initialStockFileIdentity{}, "", nil, ErrBoundary
	}
	_, mountedDigest, err := initialReadBase(mountedConfig)
	if err != nil || mountedDigest != baseDigest {
		return "", initialStockFileIdentity{}, "", nil, ErrBoundary
	}
	files := map[string]initialStockFileIdentity{}
	for _, name := range []string{"garm.toml", "api-cert.pem", "api-key.pem"} {
		a, id, err := initialStockFileInfo(filepath.Join(hostConfig, name))
		if err != nil {
			return "", initialStockFileIdentity{}, "", nil, ErrBoundary
		}
		b, other, err := initialStockFileInfo(filepath.Join(mountedConfig, name))
		if err != nil || other != id || !os.SameFile(a, b) {
			return "", initialStockFileIdentity{}, "", nil, ErrBoundary
		}
		files[name] = id
	}
	return hostDB, dbID, baseDigest, files, nil
}
func observeInitialFreshStockProof(ctx context.Context, s *Session, networkID string) (initialFreshStockProof, error) {
	before, err := initialControllerURLActualGeneration(ctx, s, networkID)
	if err != nil {
		return initialFreshStockProof{}, ErrBoundary
	}
	path, dbID, configDigest, configIDs, err := initialStockSourceIdentity(s.spec, before)
	if err != nil {
		return initialFreshStockProof{}, ErrBoundary
	}
	counts, urls, invariant, err := readInitialFreshStockCounts(ctx, path, before.ControllerUUID)
	if err != nil {
		return initialFreshStockProof{}, ErrBoundary
	}
	path2, dbID2, configDigest2, configIDs2, err := initialStockSourceIdentity(s.spec, before)
	if err != nil || path2 != path || dbID2 != dbID || configDigest2 != configDigest || !reflect.DeepEqual(configIDs2, configIDs) {
		return initialFreshStockProof{}, ErrBoundary
	}
	after, err := initialControllerURLActualGeneration(ctx, s, networkID)
	if err != nil || after != before {
		return initialFreshStockProof{}, ErrBoundary
	}
	proof := initialFreshStockProof{Version: initialFreshStockProofVersion, Generation: before, StockDatabase: dbID, ControllerUUID: before.ControllerUUID, Counts: counts, ProviderEmptyBaseSHA256: configDigest, StockConfiguration: configIDs, ControllerURLState: urls, ControllerInvariant: invariant}
	if _, err := initialFreshProofDigest(proof); err != nil {
		return initialFreshStockProof{}, ErrBoundary
	}
	return proof, nil
}

func initialFreshInvariantDigest(proof initialFreshStockProof) (string, error) {
	proof.ControllerURLState.MetadataURL = ""
	proof.ControllerURLState.CallbackURL = ""
	proof.ControllerURLState.WebhookURL = ""
	proof.ControllerURLState.AgentURL = ""
	proof.ControllerURLState.CABundleBytes = 0
	proof.ControllerURLState.CABundleSHA256 = hashBytes(nil)
	return initialFreshProofDigest(proof)
}
