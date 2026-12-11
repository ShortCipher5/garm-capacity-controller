//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"
)

var heldPoolLinks = observationCatalog{"stock_pool_holds", []string{
	`CREATE TABLE stock_pool_holds(pool_id TEXT PRIMARY KEY NOT NULL,repository_id TEXT NOT NULL,scope TEXT UNIQUE NOT NULL,stage TEXT UNIQUE NOT NULL,sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence),payload TEXT NOT NULL,digest TEXT UNIQUE NOT NULL) STRICT`,
	`CREATE TRIGGER stock_pool_hold_immutable BEFORE UPDATE ON stock_pool_holds BEGIN SELECT RAISE(ABORT,'pool hold immutable'); END`,
	`CREATE TRIGGER stock_pool_hold_permanent BEFORE DELETE ON stock_pool_holds BEGIN SELECT RAISE(ABORT,'pool hold permanent'); END`,
}}
var finishedPoolLinks = observationCatalog{"stock_pool_hold_outcomes", []string{
	`CREATE TABLE stock_pool_hold_outcomes(pool_id TEXT PRIMARY KEY REFERENCES stock_pool_holds(pool_id),state TEXT NOT NULL CHECK(state IN ('published','withdrawn')),sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)) STRICT`,
	`CREATE TRIGGER stock_pool_outcome_immutable BEFORE UPDATE ON stock_pool_hold_outcomes BEGIN SELECT RAISE(ABORT,'pool outcome immutable'); END`,
	`CREATE TRIGGER stock_pool_outcome_permanent BEFORE DELETE ON stock_pool_hold_outcomes BEGIN SELECT RAISE(ABORT,'pool outcome permanent'); END`,
}}

func stockPoolHolds(tx *sql.Tx, create bool) (bool, error) {
	a, e := heldPoolLinks.check(tx, false)
	if e != nil {
		return false, e
	}
	b, e := finishedPoolLinks.check(tx, false)
	if e != nil || a != b {
		return false, ErrDenied
	}
	if a || !create {
		return a, nil
	}
	for _, catalog := range []observationCatalog{heldPoolLinks, finishedPoolLinks} {
		if _, e = catalog.check(tx, true); e != nil {
			return false, e
		}
	}
	return true, nil
}

type stockPoolHold struct {
	Source     StockRouteSource
	Enrollment Tier2LinkEnrollmentRef
	Target     Tier2StockStageTargetPin
}

func readPoolHold(tx *sql.Tx, repo, pool, scope string) (stockPoolHold, StockRepositoryDormantLink, error) {
	var h stockPoolHold
	var link StockRepositoryDormantLink
	ok, err := stockPoolHolds(tx, false)
	if err != nil || !ok {
		return h, link, err
	}
	var raw, digest, stage string
	err = tx.QueryRow(`SELECT h.payload,h.digest,h.sequence,h.stage,COALESCE(o.state,'linked') FROM stock_pool_holds h LEFT JOIN stock_pool_hold_outcomes o USING(pool_id) WHERE h.repository_id=? AND h.pool_id=? AND h.scope=?`, repo, pool, scope).Scan(&raw, &digest, &link.Revision, &stage, &link.State)
	if errors.Is(err, sql.ErrNoRows) {
		return h, link, nil
	}
	if err != nil || json.Unmarshal([]byte(raw), &h) != nil {
		return h, link, ErrDenied
	}
	p := h.Source.Stock
	canonical, hash, err := grantHash(h)
	if err != nil || canonical != raw || hash != digest || !nativeAuditMatches(tx, link.Revision, "stock_pool_held", digest) || p.StageID != stage || p.PoolID != pool || p.RepositoryID != repo || h.Source.StockRouteScope != scope {
		return h, link, ErrDenied
	}
	link.RepositoryID, link.PoolID, link.Provider, link.HostID, link.EnrollmentID = repo, pool, p.ProviderName, h.Target.HostID, h.Enrollment.ID
	return h, link, nil
}
func (s *SQLiteStore) StockPoolDormantLink(ctx context.Context, repo, pool, scope string) (StockRepositoryDormantLink, error) {
	var out StockRepositoryDormantLink
	err := s.readTransaction(ctx, func(tx *sql.Tx) error { _, link, err := readPoolHold(tx, repo, pool, scope); out = link; return err })
	return out, err
}

func (s *SQLiteStore) StageStockPoolLink(ctx context.Context, pin Tier2StockStageTargetPin, expected Tier2LinkEnrollmentRef, source StockRouteSource, reason string, at time.Time) (StockRepositoryDormantLink, error) {
	var out StockRepositoryDormantLink
	if s == nil || !s.RuntimeLineageBound() || s.expectedSchemaVersion() != sqliteCurrentVersion || !validAdminText(reason, 256) || !routeUUID(source.StockRouteScope) {
		return out, ErrDenied
	}
	p := source.Stock
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		now := s.now()
		if !validNewStockSource(pin, source, at, now) {
			return ErrDenied
		}
		current, err := tier2StockStageEnrollmentTx(ctx, tx, pin)
		if err != nil || current != expected {
			return ErrDenied
		}
		if _, err := stockPoolHolds(tx, true); err != nil {
			return err
		}
		h := stockPoolHold{source, expected, pin}
		prior, link, err := readPoolHold(tx, p.RepositoryID, p.PoolID, source.StockRouteScope)
		if err != nil {
			return err
		}
		if link.Revision != 0 {
			if prior != h || link.State == "withdrawn" {
				return ErrBrokerConflict
			}
			out = link
			return nil
		}
		// Each recipe owns exactly one immutable stage. A different recipe cannot
		// adopt a pool already prepared on the legacy repository-scoped workflow.
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		if _, exists := cfg.Pools[p.PoolID]; exists {
			return ErrBrokerConflict
		}
		legacy, err := readStockRepositoryDormantLink(tx, p.RepositoryID)
		if err != nil {
			return err
		}
		if legacy.PoolID == p.PoolID {
			return ErrBrokerConflict
		}
		raw, digest, err := grantHash(h)
		if err != nil {
			return err
		}
		seq, err := nativeAuditSequence(tx, "stock_pool_held", digest, now)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO stock_pool_holds VALUES(?,?,?,?,?,?,?)", p.PoolID, p.RepositoryID, source.StockRouteScope, p.StageID, seq, raw, digest); err != nil {
			return err
		}
		if err = sqliteAudit(tx, "stock_pool_hold_reason", reason, now); err != nil {
			return err
		}
		_, out, err = readPoolHold(tx, p.RepositoryID, p.PoolID, source.StockRouteScope)
		return err
	})
	return out, err
}
func (s *SQLiteStore) WithdrawStockPoolDormantLink(ctx context.Context, repo, pool, scope string, revision int64, reason string) error {
	if !validAdminText(reason, 256) || revision < 1 || s.expectedSchemaVersion() != sqliteCurrentVersion {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		_, h, err := readPoolHold(tx, repo, pool, scope)
		if err != nil || h.Revision != revision {
			return ErrBrokerConflict
		}
		if h.State == "withdrawn" {
			return nil
		}
		if h.State != "linked" {
			return ErrBrokerConflict
		}
		seq, err := nativeAuditSequence(tx, "stock_pool_withdrawn", pool+" "+reason, s.now())
		if err != nil {
			return err
		}
		_, err = tx.Exec("INSERT INTO stock_pool_hold_outcomes VALUES(?,'withdrawn',?)", pool, seq)
		return err
	})
}
func validNewStockSource(pin Tier2StockStageTargetPin, s StockRouteSource, at, now time.Time) bool {
	return !at.IsZero() && !now.Before(at) && now.Sub(at) <= 5*time.Second && pin.Valid() && routeUUID(s.Controller) && s.Protocol == "stock-disabled-repository-pool-v1" && s.TemplateID > 0 && s.TemplateID < 1<<53 && s.MaxRunners > 0 && s.MaxRunners <= 1000000 && nonZeroDigest(s.PoolIdentity) && validTier2StockPins(s.Stock)
}

func sameStockRegistration(a, b StockRouteSource) bool {
	x, y := a.Stock, b.Stock
	return a.Controller == b.Controller && x.RegistrationID == y.RegistrationID && x.RepositoryID == y.RepositoryID && x.GitHubRepositoryID == y.GitHubRepositoryID && x.GitHubOwnerID == y.GitHubOwnerID && x.ManagementIdentity == y.ManagementIdentity && x.GitHubSource == y.GitHubSource && x.ForgeEndpoint == y.ForgeEndpoint
}

// resolvePreparedRoute selects the recorded catalog and never guesses which
// repository member a caller meant. The optional variant keeps old receipts
// and their unique-repository constraint byte-for-byte unchanged.
func resolvePreparedRoute(tx *sql.Tx, pool string) (r preparedStockRoute, sequence int64, digest, release string, err error) {
	for _, scope := range []bool{false, true} {
		ok, e := stockRouteCatalogFor(tx, false, scope)
		if e != nil {
			err = e
			return
		}
		if !ok {
			continue
		}
		prepared, released := stockRouteTables(scope)
		var raw, sum string
		var seq int64
		e = tx.QueryRow("SELECT payload,digest,sequence FROM "+prepared+" WHERE pool_id=?", pool).Scan(&raw, &sum, &seq)
		if errors.Is(e, sql.ErrNoRows) {
			continue
		}
		if e != nil || sequence != 0 || json.Unmarshal([]byte(raw), &r) != nil {
			err = ErrDenied
			return
		}
		canonical, hash, e := grantHash(r)
		if e != nil || canonical != raw || hash != sum || r.Source.Stock.PoolID != pool || (r.Source.StockRouteScope != "") != scope || !nativeAuditMatches(tx, seq, "stock_route_prepared", sum) {
			err = ErrDenied
			return
		}
		if scope {
			held, link, e := readPoolHold(tx, r.Source.Stock.RepositoryID, pool, r.Source.StockRouteScope)
			if e != nil || held != (stockPoolHold{r.Source, r.Enrollment, r.Target}) || link.State != "published" || link.Revision != r.DormantRevision {
				err = ErrDenied
				return
			}
			var publication int64
			if tx.QueryRow("SELECT sequence FROM stock_pool_hold_outcomes WHERE pool_id=? AND state='published'", pool).Scan(&publication) != nil || publication != seq {
				err = ErrDenied
				return
			}
		}
		sequence, digest, release = seq, sum, released
	}
	return
}

func (s *SQLiteStore) PreparedStockPoolRoute(ctx context.Context, repo, pool, scope string) (StockRouteActivationPin, error) {
	var out StockRouteActivationPin
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		r, seq, _, _, err := resolvePreparedRoute(tx, pool)
		if err != nil || seq == 0 {
			return err
		}
		if r.Source.Stock.RepositoryID != repo || r.Source.StockRouteScope != scope {
			return ErrDenied
		}
		out = StockRouteActivationPin{pool, seq}
		return nil
	})
	return out, err
}
func permitsSibling(tx *sql.Tx, r BrokerRepositoryPolicy, source StockRouteSource) bool {
	if r.MaxRunners != 0 || len(r.Pools) == 0 {
		return false
	}
	for _, p := range r.Pools {
		record, seq, _, _, err := resolvePreparedRoute(tx, p.ID)
		if err != nil || seq == 0 || (source.StockRouteScope == "" && record.Source.StockRouteScope == "") || p.MaxRunners != 0 || p.WarmIdle != 0 || !sameStockRegistration(record.Source, source) || record.Source.Stock.StageID == source.Stock.StageID {
			return false
		}
	}
	return true
}
func includesStockPool(r BrokerRepositoryPolicy, id string) bool {
	return slices.ContainsFunc(r.Pools, func(p BrokerPoolPolicy) bool { return p.ID == id })
}

// A legacy primary can be prepared after an operator already published a
// protected sibling. Ordinary handoff cannot adopt an arbitrary existing repo.
func allPreparedSiblingPools(tx *sql.Tx, r BrokerRepositoryPolicy) bool {
	if r.MaxRunners != 0 || len(r.Pools) == 0 {
		return false
	}
	for _, p := range r.Pools {
		rec, seq, _, _, err := resolvePreparedRoute(tx, p.ID)
		if err != nil || seq == 0 || rec.Source.StockRouteScope == "" || rec.Source.Stock.RepositoryID != r.ID || p.MaxRunners != 0 || p.WarmIdle != 0 {
			return false
		}
	}
	return true
}
