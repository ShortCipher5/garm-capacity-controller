//go:build linux

package admission

import (
	"database/sql"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
)

const dirStockOriginTable = `CREATE TABLE guarded_dir_stock_origins (
 request_key TEXT PRIMARY KEY NOT NULL REFERENCES guarded_dir_charges(request_key),
 stock_source TEXT NOT NULL CHECK(length(stock_source)=64),
 stock_instance TEXT NOT NULL CHECK(length(stock_instance)=36),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=8192),
 payload_sha TEXT NOT NULL CHECK(length(payload_sha)=64),
 UNIQUE(stock_source, stock_instance)
) STRICT`

func initDirStockOrigins(tx *sql.Tx) error {
	items := map[string]string{
		"guarded_dir_stock_origins":  dirStockOriginTable,
		"dir_stock_origin_no_update": `CREATE TRIGGER dir_stock_origin_no_update BEFORE UPDATE ON guarded_dir_stock_origins BEGIN SELECT RAISE(ABORT,'dir stock origin immutable'); END`,
		"dir_stock_origin_no_delete": `CREATE TRIGGER dir_stock_origin_no_delete BEFORE DELETE ON guarded_dir_stock_origins BEGIN SELECT RAISE(ABORT,'dir stock origin permanent'); END`,
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_stock_origins' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		for _, name := range []string{"guarded_dir_stock_origins", "dir_stock_origin_no_update", "dir_stock_origin_no_delete"} {
			if _, err := tx.Exec(items[name]); err != nil {
				return err
			}
		}
	} else if count != len(items) {
		return ErrGuardedDirLifecycle
	}
	for name, ddl := range items {
		var actual string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_stock_origins'", name).Scan(&actual) != nil || actual != ddl {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

// GuardedDirStockOrigin records the authenticated GARM instance and the
// numeric runner registration minted for it. GitHub can assign any matching job.
type GuardedDirStockOrigin struct {
	RequestKey    string                 `json:"request_key"`
	AllocationSHA string                 `json:"allocation_sha256"`
	Authority     StockProviderAuthority `json:"authority"`
	CommandDigest string                 `json:"command_digest"`
	StockSource   string                 `json:"stock_source"`
	StockInstance string                 `json:"stock_instance"`
	Runner        stockjit.Record        `json:"runner"`
	CreateSHA     string                 `json:"create_sha256,omitempty"`
	CreateBodySHA string                 `json:"create_body_sha256,omitempty"`
	BootstrapSHA  string                 `json:"bootstrap_sha256,omitempty"`
}

func dirStockRegistrationOrigin(request PlacementRequest, provenance stockProviderOrigin, pin GuardedDirRoute,
	source stockjit.ProtectedBootstrap) (GuardedDirStockOrigin, error) {
	a := pin.Allocation
	if !a.Staged() || !source.Valid() || !source.Instance().Valid() || request.Key == a.RequestKey {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	instance, runner := source.Instance().Facts(), source.Observation().Record()
	if instance.Repository != a.RepositoryID || instance.Pool != a.GARMPoolID ||
		instance.Provider != provenance.Authority.ProviderName || instance.Name != request.Execution.Name ||
		instance.AgentID != runner.RunnerID || runner.ControllerID != a.Controller ||
		runner.PoolID != instance.Pool || runner.Name != instance.Name ||
		!nonZeroDigest(source.Instance().SourceIdentity()) || !nonZeroDigest(provenance.CommandDigest) {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	return GuardedDirStockOrigin{
		RequestKey: request.Key, AllocationSHA: a.Digest(), Authority: provenance.Authority,
		CommandDigest: provenance.CommandDigest, StockSource: source.Instance().SourceIdentity(),
		StockInstance: instance.ID, Runner: runner,
	}, nil
}

func (stock GuardedDirStockOrigin) registrationIdentity() GuardedDirStockOrigin {
	stock.Runner.ObservedAt = time.Time{}
	stock.CreateSHA = ""
	stock.CreateBodySHA = ""
	stock.BootstrapSHA = ""
	return stock
}

func dirStockCreateOrigin(request PlacementRequest, provenance stockProviderOrigin, pin GuardedDirRoute,
	source stockjit.ProtectedBootstrap, policy nativeapi.Policy) (GuardedDirStockOrigin, error) {
	stock, err := dirStockRegistrationOrigin(request, provenance, pin, source)
	if err != nil {
		return GuardedDirStockOrigin{}, err
	}
	a := pin.Allocation
	e, r := request.Execution, request.Resources
	prepared, err := nativeapi.PrepareGuardedDir(policy, a, nativeapi.Allocation{
		Controller: e.Controller, Host: a.Host, Pool: request.Pool, Name: e.Name, RequestKey: request.Key,
		CPU: r.CPU, RAM: r.RAM, Disk: r.Disk, Runners: r.Runners, Flavor: e.Flavor, Image: e.Image,
		Fingerprint: e.Fingerprint, Type: e.Type, Arch: e.Arch, Profiles: e.Profiles,
	}, source.Payload())
	if err != nil {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	create, err := nativeapi.GuardedDirAction(prepared, "create")
	if err != nil {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	stock.CreateSHA, stock.CreateBodySHA = create.Digest(), prepared.Digest()
	stock.BootstrapSHA = evidenceDigest([]byte(source.Payload()))
	return stock, nil
}

func validateDirStockOriginTx(tx *sql.Tx, stock GuardedDirStockOrigin, pin GuardedDirRoute, now time.Time) error {
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	profile, found := profiles[stock.Authority.PoolID]
	age := now.Sub(stock.Runner.ObservedAt)
	if !found || profile.Authority != stock.Authority || profile.Repository != pin.Allocation.RepositoryID ||
		profile.SourceIdentity != stock.StockSource || stock.Runner.ObservedAt.IsZero() || age < 0 || age > 30*time.Second {
		return ErrGuardedDirLifecycle
	}
	return nil
}

func insertDirStockOrigin(tx *sql.Tx, stock GuardedDirStockOrigin) error {
	raw, err := json.Marshal(stock)
	if err != nil {
		return err
	}
	_, err = tx.Exec("INSERT INTO guarded_dir_stock_origins VALUES(?,?,?,?,?)",
		stock.RequestKey, stock.StockSource, stock.StockInstance, string(raw), evidenceDigest(raw))
	return err
}

func readDirStockOrigin(tx *sql.Tx, requestKey string, allocation nativeidentity.DirAllocation) (GuardedDirStockOrigin, error) {
	var out GuardedDirStockOrigin
	var raw, hash, source, instance string
	err := tx.QueryRow("SELECT payload,payload_sha,stock_source,stock_instance FROM guarded_dir_stock_origins WHERE request_key=?", requestKey).
		Scan(&raw, &hash, &source, &instance)
	if err != nil {
		return out, err
	}
	if evidenceDigest([]byte(raw)) != hash || json.Unmarshal([]byte(raw), &out) != nil ||
		out.RequestKey != requestKey || out.AllocationSHA != allocation.Digest() ||
		out.StockSource != source || out.StockInstance != instance || out.Runner.RunnerID <= 0 {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	plan, err := executionPlanRecord(tx, requestKey)
	if err != nil || plan.Execution.Name != out.Runner.Name ||
		checkStockProviderOrigin(tx, plan, &stockProviderOrigin{Authority: out.Authority, CommandDigest: out.CommandDigest}) != nil {
		return GuardedDirStockOrigin{}, ErrGuardedDirLifecycle
	}
	return out, nil
}
