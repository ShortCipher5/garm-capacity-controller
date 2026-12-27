package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

// Repository policy guides advisory planning. Once saved, its runner ceilings
// also constrain new SQLite commitments for observed pool owners. A policy
// edit cannot enroll a pool, issue a grant or release an outstanding charge.
type BrokerRepositoryPolicy struct {
	ID         string             `json:"id"`
	Priority   uint32             `json:"priority,omitempty"`
	Weight     uint32             `json:"weight"`
	MaxRunners int64              `json:"max_runners"`
	Pools      []BrokerPoolPolicy `json:"pools"`
}
type BrokerPoolPolicy struct {
	ID          string `json:"id"`
	MaxRunners  int64  `json:"max_runners"`
	WarmIdle    int64  `json:"warm_idle"`
	MinPrepared int64  `json:"min_prepared,omitempty"`
}

const (
	PlacementDefault          = "default"
	PlacementPreserveSoleFits = "preserve_sole_fits"
)

var placementToken = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
var currencyCode = regexp.MustCompile(`^[A-Z]{3}$`)

type PlacementEstimate struct {
	Pool              string `json:"pool"`
	Host              string `json:"host"`
	Profile           string `json:"profile"`
	CompletionSeconds int64  `json:"completion_seconds"`
	CostMicros        *int64 `json:"cost_micros"`
	ValidUntil        int64  `json:"valid_until"`
}
type PlacementModel struct {
	Version  int                 `json:"version"`
	Currency string              `json:"currency"`
	Routes   []PlacementEstimate `json:"routes"`
}

func PlacementStrategies() []string {
	return []string{PlacementDefault, PlacementPreserveSoleFits, "first_compatible", "best_fit", "balanced", "shortest_completion", "lowest_cost"}
}

type BrokerPolicy struct {
	Sharing *SharingPolicy  `json:"sharing,omitempty"`
	Targets *QueueTargets   `json:"queue_targets,omitempty"`
	Model   *PlacementModel `json:"placement_model,omitempty"`
	// Omitted by legacy editors. An explicit default resets the tie-break.
	Placement    string                   `json:"placement,omitempty"`
	Groups       []ServerGroup            `json:"groups,omitempty"`
	Revision     int64                    `json:"revision"`
	Repositories []BrokerRepositoryPolicy `json:"repositories"`
}

var ErrBrokerConflict = errors.New("advisory policy revision changed")

const sqliteBrokerPolicySchema = `
CREATE TABLE IF NOT EXISTS broker_policy (
 id INTEGER PRIMARY KEY CHECK(id=1),
 revision INTEGER NOT NULL CHECK(revision>=0),
 document BLOB NOT NULL
) STRICT;
INSERT OR IGNORE INTO broker_policy VALUES(1,0,CAST('[]' AS BLOB));
PRAGMA user_version=12;
`

// ValidateBrokerPolicy bounds operator configuration independently of any
// live inventory. IDs must later be verified against authoritative ownership
// before a runtime adapter can consume this policy.
func ValidateBrokerPolicy(p BrokerPolicy) error {
	if !p.Sharing.valid() {
		return ErrDenied
	}
	if p.Placement != "" && !slices.Contains(PlacementStrategies(), p.Placement) {
		return ErrDenied
	}
	if p.Revision < 0 || p.Revision >= 9007199254740991 || p.Repositories == nil || len(p.Repositories) > 1000 {
		return ErrDenied
	}
	repos, pools := map[string]bool{}, map[string]bool{}
	for _, r := range p.Repositories {
		if !routeUUID(r.ID) || repos[r.ID] || r.Priority > 1000000 || r.Weight < 1 || r.MaxRunners < 0 || r.MaxRunners > 1000000 || r.Pools == nil {
			return ErrDenied
		}
		repos[r.ID] = true
		for _, pool := range r.Pools {
			if !routeUUID(pool.ID) || pools[pool.ID] || pool.MaxRunners < 0 || pool.MaxRunners > r.MaxRunners || pool.WarmIdle < 0 || pool.WarmIdle > pool.MaxRunners ||
				pool.MinPrepared < 0 || pool.MinPrepared > 1 || pool.MinPrepared > pool.MaxRunners || (pool.MinPrepared > 0 && pool.WarmIdle != 0) {
				return ErrDenied
			}
			pools[pool.ID] = true
			if len(pools) > 1000 {
				return ErrDenied
			}
		}
	}
	if m := p.Model; m != nil {
		if m.Version != 1 || !currencyCode.MatchString(m.Currency) || m.Routes == nil || len(m.Routes) > 1000 {
			return ErrDenied
		}
		seen := map[[2]string]bool{}
		for _, r := range m.Routes {
			k := [2]string{r.Pool, r.Host}
			if !pools[r.Pool] || seen[k] || !placementToken.MatchString(r.Host) || !placementToken.MatchString(r.Profile) || r.CompletionSeconds < 1 || r.CompletionSeconds > 2592000 || r.CostMicros == nil || *r.CostMicros < 0 || *r.CostMicros > 1000000000000 || r.ValidUntil < 1 || r.ValidUntil > 7258118400 {
				return ErrDenied
			}
			seen[k] = true
		}
	}
	x, err := indexGroups(p)
	if err == nil && !p.validTargets(x) {
		return ErrDenied
	}
	return err
}
func (s *SQLiteStore) BrokerPolicy(ctx context.Context) (BrokerPolicy, error) {
	var p BrokerPolicy
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		p, err = sqliteBrokerPolicy(tx)
		return err
	})
	return p, err
}

// ReplaceBrokerPolicy uses a monotonically increasing CAS revision. A lost
// response must be reconciled by reading; replay with the old revision cannot
// overwrite an intervening edit, including an edit that restores old values.
func (s *SQLiteStore) ReplaceBrokerPolicy(ctx context.Context, p BrokerPolicy) error {
	return s.replaceBrokerPolicy(ctx, p, nil, false)
}

// ReplaceBrokerPolicyForHandoff keeps the commissioned native registration on
// the verified link path, alongside the persisted identity checks.
func (s *SQLiteStore) ReplaceBrokerPolicyForHandoff(ctx context.Context, p BrokerPolicy, commissionedRepo string) error {
	var ids []string
	if commissionedRepo != "" {
		ids = []string{commissionedRepo}
	}
	return s.replaceBrokerPolicy(ctx, p, ids, true)
}

func (s *SQLiteStore) ReplaceBrokerPolicyForHandoffs(ctx context.Context, p BrokerPolicy, commissionedRepos []string) error {
	// A discovery result may name an additional native repository. Only the
	// independently verified link endpoint may introduce it into policy.
	protected := slices.Clone(commissionedRepos)
	for _, r := range p.Repositories {
		if !slices.Contains(commissionedRepos, r.ID) {
			protected = append(protected, r.ID)
		}
	}
	return s.replaceBrokerPolicy(ctx, p, protected, true)
}

func (s *SQLiteStore) replaceBrokerPolicy(ctx context.Context, p BrokerPolicy, commissionedRepos []string, management bool) error {
	if err := ValidateBrokerPolicy(p); err != nil {
		return err
	}
	if p.Revision >= 9007199254740990 {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		return s.replaceBrokerPolicyTx(ctx, tx, p, commissionedRepos, management, nil)
	})
}

func (s *SQLiteStore) replaceBrokerPolicyTx(ctx context.Context, tx *sql.Tx, p BrokerPolicy, commissionedRepos []string, management bool, activation *Tier1ActivationSpec) error {
	return s.replaceBrokerDocumentTx(ctx, tx, p, commissionedRepos, management, activation, false)
}

func (s *SQLiteStore) replaceBrokerDocumentTx(ctx context.Context, tx *sql.Tx, p BrokerPolicy, commissionedRepos []string, management bool, activation *Tier1ActivationSpec, complete bool) error {
	if p.Revision >= 9007199254740990 {
		return ErrDenied
	}
	old, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return err
	}
	if old.Revision != p.Revision {
		return ErrBrokerConflict
	}
	if p.Placement == "" {
		p.Placement = old.Placement
	}
	if p.Sharing == nil && !complete {
		p.Sharing = old.Sharing
	}
	if p.Targets == nil && !complete {
		p.Targets = old.Targets
	}
	if p.Model == nil && !complete {
		p.Model = old.Model
	}
	// Legacy clients omit groups; they cannot silently clear group constraints.
	if p.Groups == nil {
		p.Groups = old.Groups
	} else {
		// Older editors may know about groups but omit the newer size quotas.
		// Removing all quotas requires an explicit empty object.
		previousLimits := map[string]map[string]int64{}
		for _, g := range old.Groups {
			previousLimits[g.ID] = g.ProfileLimits
		}
		groups := slices.Clone(p.Groups)
		for i := range groups {
			if groups[i].ProfileLimits == nil && !complete {
				groups[i].ProfileLimits = previousLimits[groups[i].ID]
			}
		}
		p.Groups = groups
	}
	if err = ValidateBrokerPolicy(p); err != nil {
		return err
	}
	for _, r := range p.Repositories {
		for _, pool := range r.Pools {
			if pool.MinPrepared > 0 && (activation == nil || !activation.CanPrepareDirPool(pool.ID)) {
				return ErrDenied
			}
		}
	}
	if activation != nil {
		previousWarm := map[string]int64{}
		for _, r := range old.Repositories {
			for _, pool := range r.Pools {
				previousWarm[pool.ID] = pool.WarmIdle
			}
		}
		for _, r := range p.Repositories {
			for _, pool := range r.Pools {
				if pool.WarmIdle > 0 && pool.WarmIdle != previousWarm[pool.ID] && activation.GuardsDirPool(pool.ID) {
					return ErrDenied
				}
			}
		}
		if err := checkActivatedPolicy(tx, p, *activation); err != nil {
			return err
		}
	}
	if err := checkStockRepositoryPolicyEdit(ctx, tx, old, p, commissionedRepos); err != nil {
		return err
	}
	if err = validateSharing(tx, p, activation); err != nil {
		return err
	}
	if err = checkGroupEdit(tx, old, p, s.now()); err != nil {
		return err
	}
	if p.Targets != nil {
		c, _, _, _, e := sqliteMetadata(tx)
		if e != nil {
			return e
		}
		if e = checkTargetSlots(tx, p, c, activation); e != nil {
			return e
		}
	}
	if management {
		if err := checkManagedPoolDetachment(ctx, tx, old, p); err != nil {
			return err
		}
	}
	if err := invalidateEditedRepositoryPauses(tx, old, p); err != nil {
		return err
	}
	return s.persistBrokerPolicyTx(tx, p)
}

func (s *SQLiteStore) persistBrokerPolicyTx(tx *sql.Tx, p BrokerPolicy) error {
	body, err := json.Marshal(p.Repositories)
	if err != nil {
		return err
	}
	groups, err := p.groupDocument()
	if err != nil {
		return err
	}
	if _, err = tx.Exec("UPDATE broker_group_policy SET document=? WHERE id=1", groups); err != nil {
		return err
	}
	result, err := tx.Exec("UPDATE broker_policy SET revision=revision+1,document=? WHERE id=1 AND revision=?", body, p.Revision)
	if err != nil {
		return err
	}
	count, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if count != 1 {
		return ErrBrokerConflict
	}
	return sqliteAudit(tx, "advisory_broker_policy_replaced", "", s.now())
}

// CanPrepareDirPool reports commissioning eligibility only. Each actual
// preparation still requires fresh evidence and an atomic budget decision.
func (a Tier1ActivationSpec) CanPrepareDirPool(pool string) bool {
	_, commissioned := a.CommissionedBirthScope(pool)
	return commissioned && a.ConcurrentDirPools && nonZeroDigest(a.DirPreparationKeys[pool])
}

// Keep the legacy array until the operator explicitly configures placement.
// The repository document remains an array for SQLite's membership triggers.
type groupPolicyDocument struct {
	Sharing   *SharingPolicy  `json:"sharing,omitempty"`
	Targets   *QueueTargets   `json:"queue_targets,omitempty"`
	Model     *PlacementModel `json:"placement_model,omitempty"`
	Groups    []ServerGroup   `json:"groups"`
	Placement string          `json:"placement"`
}

func (p BrokerPolicy) groupDocument() ([]byte, error) {
	if p.Placement == "" && p.Model == nil && p.Targets == nil && p.Sharing == nil {
		return json.Marshal(p.Groups)
	}
	return json.Marshal(groupPolicyDocument{Sharing: p.Sharing, Targets: p.Targets, Groups: p.Groups, Placement: p.Placement, Model: p.Model})
}

func (p *BrokerPolicy) readGroupDocument(raw []byte) bool {
	if json.Unmarshal(raw, &p.Groups) == nil {
		return p.Groups != nil
	}
	var doc groupPolicyDocument
	if json.Unmarshal(raw, &doc) != nil || doc.Groups == nil || (doc.Placement == "" && doc.Model == nil && doc.Targets == nil && doc.Sharing == nil) {
		return false
	}
	p.Sharing = doc.Sharing
	p.Targets = doc.Targets
	p.Groups, p.Placement, p.Model = doc.Groups, doc.Placement, doc.Model
	return true
}
