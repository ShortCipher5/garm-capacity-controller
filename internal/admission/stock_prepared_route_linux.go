//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"
)

// StockRouteSource joins the confirmed managed-stock stage and subsequent
// authenticated per-repository readback. It never comes from a browser request.
type StockRouteSource struct {
	StockRouteScope                    string `json:",omitempty"`
	Stock                              Tier2LinkStockPins
	Controller, Protocol, PoolIdentity string
	TemplateID                         uint64
	MaxRunners                         int64
}

type StockRouteReview struct {
	Budget         Resources `json:"budget"`
	TemplateID     uint64    `json:"template_id"`
	StageID        string    `json:"stage_id"`
	RegistrationID string    `json:"registration_id"`
	ReviewSHA256   string    `json:"review_sha256"`
}

type StockRouteActivationPin struct {
	PoolID   string `json:"pool_id"`
	Sequence int64  `json:"sequence"`
}

type preparedStockRoute struct {
	Source                          StockRouteSource
	Enrollment                      Tier2LinkEnrollmentRef
	Target                          Tier2StockStageTargetPin
	Budget                          Resources
	DormantRevision, PolicyRevision int64
}

var preparedStockCatalog = observationCatalog{"stock_prepared_routes", []string{
	`CREATE TABLE stock_prepared_routes (pool_id TEXT PRIMARY KEY NOT NULL, repository_id TEXT UNIQUE NOT NULL, sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), payload TEXT NOT NULL, digest TEXT NOT NULL) STRICT`,
	`CREATE TRIGGER stock_prepared_no_update BEFORE UPDATE ON stock_prepared_routes BEGIN SELECT RAISE(ABORT,'prepared stock route immutable'); END`,
	`CREATE TRIGGER stock_prepared_no_delete BEFORE DELETE ON stock_prepared_routes BEGIN SELECT RAISE(ABORT,'prepared stock route permanent'); END`,
}}
var releasedStockCatalog = observationCatalog{"stock_prepared_activations", []string{
	`CREATE TABLE stock_prepared_activations (pool_id TEXT PRIMARY KEY NOT NULL REFERENCES stock_prepared_routes(pool_id), activation_sequence INTEGER NOT NULL REFERENCES audit(sequence)) STRICT`,
	`CREATE TRIGGER stock_release_requires_activation BEFORE INSERT ON stock_prepared_activations WHEN NOT EXISTS (SELECT 1 FROM tier1_active_activations a, json_each(a.payload,'$.prepared_stock_routes') p JOIN stock_prepared_routes s ON s.pool_id=NEW.pool_id WHERE a.record_sequence=NEW.activation_sequence AND json_extract(p.value,'$.pool_id')=s.pool_id AND json_extract(p.value,'$.sequence')=s.sequence) BEGIN SELECT RAISE(ABORT,'stock route requires exact activation'); END`,
	`CREATE TRIGGER stock_release_no_update BEFORE UPDATE ON stock_prepared_activations BEGIN SELECT RAISE(ABORT,'stock release immutable'); END`,
	`CREATE TRIGGER stock_release_no_delete BEFORE DELETE ON stock_prepared_activations BEGIN SELECT RAISE(ABORT,'stock release permanent'); END`,
}}

const heldStock = " IN (SELECT pool_id FROM stock_prepared_routes EXCEPT SELECT pool_id FROM stock_prepared_activations)"

var stockRouteGuards = map[string]string{
	"stock_prepared_blocks_grant":           `CREATE TRIGGER stock_prepared_blocks_grant BEFORE INSERT ON broker_grants WHEN json_extract(NEW.payload,'$.authority.pool_id')` + heldStock + ` BEGIN SELECT RAISE(ABORT,'stock route inactive'); END`,
	"stock_prepared_blocks_reservation":     `CREATE TRIGGER stock_prepared_blocks_reservation BEFORE INSERT ON reservations WHEN NEW.pool` + heldStock + ` BEGIN SELECT RAISE(ABORT,'stock route inactive'); END`,
	"stock_prepared_blocks_positive_policy": `CREATE TRIGGER stock_prepared_blocks_positive_policy BEFORE UPDATE ON broker_policy WHEN EXISTS (SELECT 1 FROM json_each(NEW.document) r,json_each(r.value,'$.pools') p WHERE json_extract(p.value,'$.id')` + heldStock + ` AND (json_extract(r.value,'$.max_runners')!=0 OR json_extract(p.value,'$.max_runners')!=0 OR json_extract(p.value,'$.warm_idle')!=0)) BEGIN SELECT RAISE(ABORT,'stock route inactive'); END`,
}

func stockRouteCatalog(tx *sql.Tx, create bool) (bool, error) {
	return stockRouteCatalogFor(tx, create, false)
}
func stockRouteTables(scoped bool) (string, string) {
	if scoped {
		return "stock_scoped_prepared_routes", "stock_scoped_prepared_activations"
	}
	return preparedStockCatalog.table, releasedStockCatalog.table
}
func stockRouteCatalogFor(tx *sql.Tx, create, scoped bool) (bool, error) {
	prepared, released, guards := preparedStockCatalog, releasedStockCatalog, stockRouteGuards
	names := strings.NewReplacer()
	if scoped {
		names = strings.NewReplacer("stock_prepared_", "stock_scoped_prepared_", "stock_release_", "stock_scoped_release_", "repository_id TEXT UNIQUE NOT NULL", "repository_id TEXT NOT NULL")
		adapt := func(c observationCatalog) observationCatalog {
			d := observationCatalog{table: names.Replace(c.table)}
			for _, sql := range c.ddl {
				d.ddl = append(d.ddl, names.Replace(sql))
			}
			return d
		}
		prepared, released = adapt(prepared), adapt(released)
		guards = map[string]string{}
		for k, v := range stockRouteGuards {
			guards[names.Replace(k)] = names.Replace(v)
		}
	}
	exists, err := prepared.check(tx, false)
	if err != nil {
		return false, err
	}
	if !exists {
		var partial bool
		if err := tx.QueryRow(names.Replace("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name IN ('stock_prepared_activations','stock_prepared_blocks_grant','stock_prepared_blocks_reservation','stock_prepared_blocks_positive_policy'))")).Scan(&partial); err != nil || partial {
			return false, ErrDenied
		}
		if !create {
			return false, nil
		}
	}
	if _, err = prepared.check(tx, create); err != nil {
		return false, err
	}
	ok, err := released.check(tx, create && !exists)
	if err != nil || !ok {
		return false, ErrDenied
	}
	for name, ddl := range guards {
		if !exists {
			if _, err = tx.Exec(ddl); err != nil {
				return false, err
			}
		}
		var actual string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE type='trigger' AND name=?", name).Scan(&actual) != nil || actual != ddl {
			return false, ErrDenied
		}
	}
	return true, nil
}

func stockRouteCandidate(tx *sql.Tx, ctx context.Context, pin Tier2StockStageTargetPin, expected Tier2LinkEnrollmentRef, source StockRouteSource, at, now time.Time) (preparedStockRoute, StockRouteReview, error) {
	var none preparedStockRoute
	var empty StockRouteReview
	p := source.Stock
	if !validNewStockSource(pin, source, at, now) {
		return none, empty, ErrDenied
	}
	enrolled, err := tier2StockStageEnrollmentTx(ctx, tx, pin)
	if err != nil || enrolled != expected {
		return none, empty, ErrDenied
	}
	var dormant StockRepositoryDormantLink
	if source.StockRouteScope != "" {
		var held stockPoolHold
		held, dormant, err = readPoolHold(tx, p.RepositoryID, p.PoolID, source.StockRouteScope)
		if err != nil || held != (stockPoolHold{source, expected, pin}) {
			return none, empty, ErrDenied
		}
	} else {
		dormant, err = readStockRepositoryDormantLink(tx, p.RepositoryID)
	}
	if err != nil || dormant.State != "linked" || dormant.PoolID != p.PoolID || dormant.Provider != p.ProviderName || dormant.HostID != pin.HostID || dormant.EnrollmentID != enrolled.ID {
		return none, empty, ErrDenied
	}
	cfg, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return none, empty, err
	}
	if _, ok := cfg.Pools[p.PoolID]; ok {
		return none, empty, ErrBrokerConflict
	}
	budget := cfg.Hosts[pin.HostID].Budget
	budget.Runners = min(budget.Runners, source.MaxRunners)
	if budget.CPU <= 0 || budget.RAM <= 0 || budget.Runners <= 0 {
		return none, empty, ErrDenied
	}
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return none, empty, err
	}
	for _, r := range policy.Repositories {
		if (r.ID == p.RepositoryID && !permitsSibling(tx, r, source)) || slices.ContainsFunc(r.Pools, func(pool BrokerPoolPolicy) bool { return pool.ID == p.PoolID }) {
			return none, empty, ErrBrokerConflict
		}
	}
	record := preparedStockRoute{source, enrolled, pin, budget, dormant.Revision, policy.Revision}
	_, digest, err := grantHash(record)
	return record, StockRouteReview{budget, source.TemplateID, p.StageID, p.RegistrationID, digest}, err
}

func (s *SQLiteStore) ReviewNewStockRoute(ctx context.Context, pin Tier2StockStageTargetPin, enrollment Tier2LinkEnrollmentRef, source StockRouteSource, at time.Time) (StockRouteReview, error) {
	var result StockRouteReview
	if s == nil || !s.RuntimeLineageBound() || s.expectedSchemaVersion() != sqliteCurrentVersion {
		return result, ErrDenied
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		_, out, err := stockRouteCandidate(tx, ctx, pin, enrollment, source, at, s.now())
		result = out
		return err
	})
	return result, err
}

// PrepareNewStockRoute registers only the returned UUID. The protection applies
// to policy edits, grant creation and reservations throughout v32 and migration.
func (s *SQLiteStore) PrepareNewStockRoute(ctx context.Context, pin Tier2StockStageTargetPin, enrollment Tier2LinkEnrollmentRef, source StockRouteSource, at time.Time, revision, dormantRevision int64, digest, reason string) (StockRouteActivationPin, error) {
	var out StockRouteActivationPin
	if s == nil || !s.RuntimeLineageBound() || s.expectedSchemaVersion() != sqliteCurrentVersion || !validAdminText(reason, 256) || !nonZeroDigest(digest) {
		return out, ErrDenied
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.now()
		scoped := source.StockRouteScope != ""
		if scoped {
			recorded, seq, hash, _, err := resolvePreparedRoute(tx, source.Stock.PoolID)
			if err != nil {
				return err
			}
			if seq != 0 {
				if recorded.Target != pin || recorded.Enrollment != enrollment || recorded.Source != source || recorded.PolicyRevision != revision || recorded.DormantRevision != dormantRevision || hash != digest {
					return ErrBrokerConflict
				}
				out = StockRouteActivationPin{source.Stock.PoolID, seq}
				return nil
			}
		}
		rec, view, err := stockRouteCandidate(tx, ctx, pin, enrollment, source, at, now)
		if err != nil {
			return err
		}
		if view.ReviewSHA256 != digest || revision != rec.PolicyRevision || dormantRevision != rec.DormantRevision {
			return ErrBrokerConflict
		}
		if _, err = stockRouteCatalogFor(tx, true, scoped); err != nil {
			return err
		}
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		p := source.Stock
		cfg.Pools[p.PoolID] = Pool{Budget: rec.Budget, Hosts: []string{pin.HostID}}
		if err = validateConfig(cfg); err != nil {
			return err
		}
		doc, err := json.Marshal(cfg)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE metadata SET config=?,ready=0,nonce='',began_at='' WHERE id=1", doc); err != nil {
			return err
		}
		policy, err := sqliteBrokerPolicy(tx)
		if err != nil {
			return err
		}
		idx := slices.IndexFunc(policy.Repositories, func(r BrokerRepositoryPolicy) bool { return r.ID == p.RepositoryID })
		if idx < 0 {
			policy.Repositories = append(policy.Repositories, BrokerRepositoryPolicy{ID: p.RepositoryID, Weight: 1, Pools: []BrokerPoolPolicy{{ID: p.PoolID}}})
		} else if permitsSibling(tx, policy.Repositories[idx], source) {
			policy.Repositories[idx].Pools = append(policy.Repositories[idx].Pools, BrokerPoolPolicy{ID: p.PoolID})
		} else {
			return ErrBrokerConflict
		}
		if err = ValidateBrokerPolicy(policy); err != nil {
			return err
		}
		raw, _, err := grantHash(rec)
		if err != nil {
			return err
		}
		if err = sqliteAudit(tx, "stock_route_prepared", digest, now); err != nil {
			return err
		}
		out.PoolID = p.PoolID
		if err = tx.QueryRow("SELECT last_insert_rowid()").Scan(&out.Sequence); err != nil {
			return err
		}
		prepared, _ := stockRouteTables(scoped)
		if _, err = tx.Exec("INSERT INTO "+prepared+" VALUES(?,?,?,?,?)", p.PoolID, p.RepositoryID, out.Sequence, raw, digest); err != nil {
			return err
		}
		if scoped {
			if _, err = tx.Exec("INSERT INTO stock_pool_hold_outcomes VALUES(?,'published',?)", p.PoolID, out.Sequence); err != nil {
				return err
			}
		} else {
			if _, err = tx.Exec(stockRepositoryPolicySchema); err != nil {
				return err
			}
			if _, err = tx.Exec("INSERT INTO stock_repository_policy_links VALUES(?,?,?)", p.RepositoryID, p.PoolID, p.ProviderName); err != nil {
				return err
			}
			if _, err = tx.Exec("UPDATE stock_repository_dormant_links SET state='published' WHERE repository_id=? AND revision=?", p.RepositoryID, dormantRevision); err != nil {
				return err
			}
		}
		doc, err = json.Marshal(policy.Repositories)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("UPDATE broker_policy SET document=?,revision=revision+1 WHERE id=1 AND revision=?", doc, revision); err != nil {
			return err
		}
		return sqliteAudit(tx, "stock_route_preparation_reason", reason, now)
	})
	if err != nil {
		return StockRouteActivationPin{}, err
	}
	return out, nil
}

func (s *SQLiteStore) PreparedStockRoute(ctx context.Context, repo string) (StockRouteActivationPin, error) {
	var out StockRouteActivationPin
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		found, err := stockRouteCatalog(tx, false)
		if !found || err != nil {
			return err
		}
		return tx.QueryRow("SELECT pool_id,sequence FROM stock_prepared_routes WHERE repository_id=?", repo).Scan(&out.PoolID, &out.Sequence)
	})
	return out, err
}

func releasePreparedStockRoutes(tx *sql.Tx, spec Tier1ActivationSpec, seq int64) error {
	for _, scoped := range []bool{false, true} {
		if _, err := stockRouteCatalogFor(tx, false, scoped); err != nil {
			return err
		}
	}
	pending := map[string]int64{}
	for _, pin := range spec.PreparedStockRoutes {
		if !routeUUID(pin.PoolID) || pin.Sequence <= 0 || pending[pin.PoolID] != 0 {
			return ErrTier1NotActivated
		}
		pending[pin.PoolID] = pin.Sequence
	}
	activate := func(pool, host, repo, provider, fingerprint string, numeric int64) error {
		rec, actual, _, release, err := resolvePreparedRoute(tx, pool)
		if err != nil {
			return err
		}
		if actual == 0 && pending[pool] == 0 {
			return nil
		}
		if actual == 0 || actual != pending[pool] {
			return ErrTier1NotActivated
		}
		p := rec.Source.Stock
		if rec.Target.HostID != host || p.RepositoryID != repo || p.PoolID != pool || p.ProviderName != provider || rec.Source.Controller != spec.ControllerID || fingerprint != rec.Source.PoolIdentity || numeric != 0 && numeric != p.GitHubRepositoryID {
			return ErrTier1NotActivated
		}
		enrolled, err := tier2StockStageEnrollmentTx(context.Background(), tx, rec.Target)
		if err != nil || enrolled != rec.Enrollment {
			return ErrTier1NotActivated
		}
		if _, err = tx.Exec("INSERT INTO "+release+" VALUES(?,?)", pool, seq); err != nil {
			return err
		}
		delete(pending, pool)
		return nil
	}
	profiles, err := sqliteBrokerPoolProfiles(tx)
	if err != nil {
		return err
	}
	for _, sc := range spec.Scopes {
		if err = activate(sc.PoolID, sc.Host, sc.RepositoryID, sc.Authority.ProviderName, profiles[sc.PoolID].PoolFingerprint, 0); err != nil {
			return err
		}
	}
	for _, b := range spec.BirthScopes {
		sc := b.Scope
		if err = activate(sc.PoolID, sc.Host, sc.RepositoryID, b.Authority.ProviderName, b.PoolFingerprint, sc.RepositoryNumericID); err != nil {
			return err
		}
	}
	if len(pending) != 0 {
		return ErrTier1NotActivated
	}
	return nil
}

// A newly prepared fleet has no physical first generation to inventory yet.
// Its first membership edit may include only specifically held routes and
// disabled, currently enrolled hosts on a ledger that has never admitted work.
func firstPreparedStockGroups(tx *sql.Tx, old, next BrokerPolicy) bool {
	if len(old.Groups) != 0 || len(next.Groups) == 0 {
		return false
	}
	hasLegacy, err := stockRouteCatalog(tx, false)
	if err != nil {
		return false
	}
	hasScoped, err := stockRouteCatalogFor(tx, false, true)
	if err != nil || !hasLegacy && !hasScoped {
		return false
	}
	for _, scoped := range []bool{false, true} {
		if (!scoped && !hasLegacy) || (scoped && !hasScoped) {
			continue
		}
		_, table := stockRouteTables(scoped)
		var used bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM "+table+")").Scan(&used) != nil || used {
			return false
		}
	}
	var used bool
	if tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM reservations UNION ALL SELECT 1 FROM inventory UNION ALL SELECT 1 FROM host_bindings UNION ALL SELECT 1 FROM broker_grants UNION ALL SELECT 1 FROM broker_grant_batches UNION ALL SELECT 1 FROM native_domain_bindings UNION ALL SELECT 1 FROM broker_pool_profiles LIMIT 1)`).Scan(&used) != nil || used {
		return false
	}
	pinned := map[string]string{}
	for _, r := range next.Repositories {
		for _, p := range r.Pools {
			if r.MaxRunners != 0 || p.MaxRunners != 0 || p.WarmIdle != 0 {
				return false
			}
			rec, seq, _, _, err := resolvePreparedRoute(tx, p.ID)
			if err != nil || seq == 0 || rec.Source.Stock.RepositoryID != r.ID {
				return false
			}
			e, err := tier2StockStageEnrollmentTx(context.Background(), tx, rec.Target)
			if err != nil || e != rec.Enrollment {
				return false
			}
			pinned[p.ID] = e.HostID
		}
	}
	for _, g := range next.Groups {
		memberships := slices.Clone(g.Pools)
		for _, r := range next.Repositories {
			if slices.Contains(g.Repositories, r.ID) {
				for _, pool := range r.Pools {
					memberships = append(memberships, pool.ID)
				}
			}
		}
		if len(g.Hosts) == 0 || len(memberships) == 0 {
			return false
		}
		members := map[string]bool{}
		for _, pool := range memberships {
			host, ok := pinned[pool]
			if !ok || !slices.Contains(g.Hosts, host) {
				return false
			}
			members[host] = true
		}
		for _, host := range g.Hosts {
			if !members[host] {
				return false
			}
		}
	}
	return true
}
