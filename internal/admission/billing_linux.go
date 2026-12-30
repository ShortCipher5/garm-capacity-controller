package admission

import (
	"context"
	"database/sql"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Financial records project the same de-duplicated charges as admission.
// A rate is per occupied runner slot-hour. Intervals never own a resource.
var costIntervals = observationCatalog{"cost_intervals", []string{
	`CREATE TABLE cost_intervals(id INTEGER PRIMARY KEY, charge TEXT NOT NULL, starts INTEGER NOT NULL, ends INTEGER, seq INTEGER NOT NULL REFERENCES audit(sequence), detail BLOB NOT NULL, digest TEXT NOT NULL, CHECK(ends IS NULL OR ends>=starts)) STRICT`,
	`CREATE UNIQUE INDEX cost_live ON cost_intervals(charge) WHERE ends IS NULL`,
	`CREATE INDEX cost_end ON cost_intervals(ends,starts)`,
	`CREATE TRIGGER cost_keep BEFORE DELETE ON cost_intervals BEGIN SELECT RAISE(ABORT,'permanent period'); END`,
	`CREATE TRIGGER cost_seal BEFORE UPDATE ON cost_intervals WHEN OLD.ends IS NOT NULL OR NEW.ends IS NULL OR OLD.id!=NEW.id OR OLD.charge!=NEW.charge OR OLD.starts!=NEW.starts OR OLD.seq!=NEW.seq OR OLD.detail!=NEW.detail OR OLD.digest!=NEW.digest BEGIN SELECT RAISE(ABORT,'sealed period'); END`,
}}

type BudgetPolicy struct {
	Version   int              `json:"version"`
	Source    string           `json:"price_source"`
	Currency  string           `json:"currency"`
	Offset    int              `json:"utc_offset_minutes"`
	Method    string           `json:"allocation"`
	Expires   time.Time        `json:"price_valid_until"`
	Rates     map[string]int64 `json:"host_micros_per_slot_hour"`
	Limits    map[string]int64 `json:"monthly_micros"`
	Threshold int              `json:"warning_percent"`
	Enforce   bool             `json:"enforce"`
	Unknown   string           `json:"unknown_price"`
	Correct   string           `json:"correct_version,omitempty"`
}
type BudgetVersion struct {
	ID         string       `json:"version_id"`
	At         time.Time    `json:"effective_from"`
	Policy     BudgetPolicy `json:"policy"`
	Generation uint64       `json:"generation"`
}
type BudgetEdit struct {
	Operation  string       `json:"operation"`
	Generation uint64       `json:"generation"`
	Policy     BudgetPolicy `json:"policy"`
	Review     string       `json:"review,omitempty"`
}
type BudgetSettings struct {
	Generation uint64          `json:"generation"`
	History    []BudgetVersion `json:"history"`
	Current    BudgetVersion   `json:"current"`
	Review     string          `json:"review,omitempty"`
}
type billingPart struct {
	Host, Repo, Group, Workflow, Phase, Request string
	Slots                                       int64
}
type costPeriod struct {
	billingPart
	ID        string
	From, End int64
}

func billingVersions(tx *sql.Tx) ([]BudgetVersion, error) {
	ok, e := costIntervals.check(tx, false)
	if e != nil {
		return nil, e
	}
	var count int
	if tx.QueryRow("SELECT count(*) FROM audit WHERE kind='slot_budget'").Scan(&count) != nil {
		return nil, ErrDenied
	}
	if !ok {
		if count != 0 {
			return nil, ErrDenied
		}
		return nil, nil
	}
	rows, e := tx.Query("SELECT j.operation,j.document,a.kind,a.request_key FROM operator_journal j JOIN audit a ON j.seq=a.sequence WHERE j.kind='slot_budget' ORDER BY j.seq")
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []BudgetVersion
	for rows.Next() {
		var v BudgetVersion
		var raw []byte
		var op, kind, key string
		if rows.Scan(&op, &raw, &kind, &key) != nil || kind != "slot_budget" || op != key || json.Unmarshal(raw, &v) != nil || op != v.ID || len(out) > 0 && v.At.Before(out[len(out)-1].At) {
			return nil, ErrDenied
		}
		out = append(out, v)
	}
	if len(out) == 0 || len(out) != count {
		return nil, ErrDenied
	}
	return out, rows.Err()
}
func currentBudget(history []BudgetVersion) BudgetVersion {
	for i := len(history) - 1; i >= 0; i-- {
		if history[i].Policy.Correct == "" {
			return history[i]
		}
	}
	return BudgetVersion{}
}
func (q BudgetPolicy) validate(tx *sql.Tx, versions []BudgetVersion, now time.Time) error {
	if q.Version != 1 || !placementToken.MatchString(q.Source) || !currencyCode.MatchString(q.Currency) || q.Offset < -720 || q.Offset > 840 || q.Offset%15 != 0 || q.Method != "slot_hour" || q.Threshold < 1 || q.Threshold > 100 || len(q.Rates) > 512 || len(q.Limits) > 1024 || q.Unknown != "report" && q.Unknown != "deny_growth" || q.Enforce && (q.Unknown != "deny_growth" || len(q.Limits) == 0) {
		return ErrDenied
	}
	old := currentBudget(versions)
	if old.ID != "" && (old.Policy.Offset != q.Offset || old.Policy.Currency != q.Currency) {
		return ErrDenied
	}
	for _, n := range q.Rates {
		if n <= 0 || n > 1e10 {
			return ErrDenied
		}
	}
	if q.Correct != "" {
		for _, v := range versions {
			if v.ID == q.Correct && v.Policy.Correct == "" && v.ID != old.ID {
				base := v.Policy
				base.Source, base.Rates, base.Correct = q.Source, q.Rates, q.Correct
				if fleetHash(base) == fleetHash(q) {
					return nil
				}
			}
		}
		return ErrDenied
	}
	if !now.Before(q.Expires) || q.Expires.After(now.Add(366*24*time.Hour)) {
		return ErrDenied
	}
	cfg, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	p, e := sqliteBrokerPolicy(tx)
	if e != nil {
		return e
	}
	scopes := map[string]bool{}
	for _, r := range p.Repositories {
		scopes["repository/"+r.ID] = true
	}
	for _, g := range p.Groups {
		if g.ParentID == "" {
			scopes["group/"+g.ID] = true
		}
	}
	for k, n := range q.Limits {
		if !scopes[k] || n <= 0 || n > 8e15 {
			return ErrDenied
		}
	}
	for k := range q.Rates {
		if _, ok := cfg.Hosts[k]; !ok {
			return ErrDenied
		}
	}
	if q.Enforce {
		_, end := q.month(now)
		if q.Expires.Before(end) {
			return ErrDenied
		}
		for k := range cfg.Hosts {
			if q.Rates[k] == 0 {
				return ErrDenied
			}
		}
	}
	return nil
}
func (q BudgetPolicy) month(at time.Time) (time.Time, time.Time) {
	z := time.FixedZone("billing", q.Offset*60)
	t := at.In(z)
	start := time.Date(t.Year(), t.Month(), 1, 0, 0, 0, 0, z)
	return start, start.AddDate(0, 1, 0)
}
func (s *SQLiteStore) BudgetSettings(ctx context.Context, gen uint64, leaf string, edit *BudgetEdit) (BudgetSettings, error) {
	var out BudgetSettings
	out.Generation = gen
	var head int64
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != gen || act.Spec.OperatorClientLeaf != leaf {
			return ErrDenied
		}
		out.History, err = billingVersions(tx)
		if err != nil {
			return err
		}
		out.Current = currentBudget(out.History)
		if edit != nil {
			if gen != edit.Generation || edit.Policy.validate(tx, out.History, s.now()) != nil {
				return ErrDenied
			}
			if err := tx.QueryRow("SELECT coalesce(max(sequence),0) FROM audit").Scan(&head); err != nil {
				return err
			}
			out.Review = fleetHash([]any{"slot_budget/v1", act.PayloadHash, leaf, gen, head, edit.Policy})
		}
		return nil
	})
	if e != nil || edit == nil || edit.Review == "" {
		return out, e
	}
	if edit.Review != out.Review {
		return out, ErrBrokerConflict
	}
	env := Tier1WriterEnvelope{Generation: gen, OperationID: edit.Operation, CallerFingerprint: leaf, Role: Tier1RoleOperator, OpKind: "slot_budget", RequestDigest: fleetHash(edit), ExpectedSequence: head, RequireSequence: true}
	_, _, _, e = s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		if edit.Policy.validate(tx, out.History, now) != nil {
			return nil, ErrDenied
		}
		if _, err := costIntervals.check(tx, true); err != nil {
			return nil, err
		}
		v := BudgetVersion{edit.Operation, now, edit.Policy, gen}
		_, err := appendOperator(tx, now, gen, v.ID, leaf, "slot_budget", "fleet", edit.Policy.Correct, v)
		return []byte("{}"), err
	})
	if e != nil {
		return out, e
	}
	return s.BudgetSettings(ctx, gen, leaf, nil)
}

func readCosts(tx *sql.Tx, from, end int64, open bool) ([]costPeriod, error) {
	query := "SELECT charge,starts,coalesce(ends,0),detail,digest FROM cost_intervals WHERE "
	var args []any
	if open {
		query += "ends IS NULL"
	} else {
		query += "starts<? AND (ends IS NULL OR ends>?)"
		args = []any{end, from}
	}
	rows, e := tx.Query(query+" ORDER BY id", args...)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var costs []costPeriod
	for rows.Next() {
		var x costPeriod
		var b []byte
		var digest string
		if rows.Scan(&x.ID, &x.From, &x.End, &b, &digest) != nil || json.Unmarshal(b, &x.billingPart) != nil || fleetHash([]any{x.ID, x.From, x.billingPart}) != digest || x.Slots < 1 {
			return nil, ErrDenied
		}
		costs = append(costs, x)
	}
	return costs, rows.Err()
}

func billingParts(tx *sql.Tx, now time.Time) (map[string]billingPart, bool, error) {
	view := OutstandingView{ObservedAt: now}
	charges, e := outstandingRows(tx, &view)
	if e != nil {
		return nil, false, e
	}
	p, e := sqliteBrokerPolicy(tx)
	if e != nil {
		return nil, false, e
	}
	groups, e := indexGroups(p)
	if e != nil {
		return nil, false, e
	}
	profiles, e := sqliteBrokerPoolProfiles(tx)
	if e != nil {
		return nil, false, e
	}
	out := map[string]billingPart{}
	for _, c := range charges {
		if c.Size.Runners == 0 {
			continue
		}
		x := billingPart{Host: c.Host, Slots: c.Size.Runners, Repo: profiles[c.Pool].Repository, Group: groups.byPool[c.Pool], Phase: "unattributed"}
		id := c.ID
		switch {
		case c.Lane != nil:
			id = chargeReference("request", c.Lane.RequestKey)
			x.Workflow = c.Lane.WorkflowID
			x.Request = c.Lane.StockRequest
		case c.Kind == "preparation":
			id = c.Request
		case c.Grant != "":
			id = c.Grant
		}
		switch {
		case c.Condition == "conflict" || c.Condition == "ownership" || c.State == "failed" || c.State == "unknown" || c.Stage == "expired" || c.Stage == "unavailable":
			x.Phase = "held"
		case c.State == "idle" || c.State == "prepared":
			x.Phase = "idle"
		case c.Kind == "preparation" || c.Condition == "provisioning":
			x.Phase = "preparation"
		case c.Stage == "completed" || c.Condition == "retiring":
			x.Phase = "retirement"
		}
		if _, ok := out[id]; ok || id == "" {
			return nil, false, ErrDenied
		}
		out[id] = x
	}
	return out, view.UnmatchedLanes != 0, nil
}

// Called after mutation but before the final freshness checks and COMMIT.
// No independent transaction, audit-head change or external observation.
func (s *SQLiteStore) syncCosts(tx *sql.Tx) error {
	var exists bool
	if e := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='cost_intervals')").Scan(&exists); e != nil {
		return e
	}
	if !exists {
		var journal, installed bool
		if tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='operator_journal')").Scan(&journal) != nil || journal && (tx.QueryRow("SELECT EXISTS(SELECT 1 FROM operator_journal WHERE kind='slot_budget')").Scan(&installed) != nil || installed) {
			return ErrDenied
		}
		return nil
	}
	versions, e := billingVersions(tx)
	if e != nil {
		return e
	}
	var head int64
	var kind string
	if tx.QueryRow("SELECT sequence,kind FROM audit ORDER BY sequence DESC LIMIT 1").Scan(&head, &kind) != nil {
		return ErrDenied
	}
	now := s.now().UTC()
	parts, ambiguous, e := billingParts(tx, now)
	if e != nil {
		return e
	}
	live, e := readCosts(tx, 0, 0, true)
	if e != nil {
		return e
	}

	growth := false
	affected := map[string]bool{}
	mark := func(x billingPart) {
		growth = true
		affected["repository/"+x.Repo] = true
		affected["group/"+x.Group] = true
	}
	for _, x := range live {
		next, ok := parts[x.ID]
		if ok && next == x.billingPart {
			delete(parts, x.ID)
			continue
		}
		if ok && next.Slots > x.Slots {
			mark(next)
		}
		if now.UnixMilli() < x.From {
			return ErrDenied
		}
		if _, err := tx.Exec("UPDATE cost_intervals SET ends=? WHERE charge=? AND ends IS NULL", now.UnixMilli(), x.ID); err != nil {
			return err
		}
		if ok {
			if err := insertCost(tx, x.ID, now, head, next); err != nil {
				return err
			}
			delete(parts, x.ID)
		}
	}
	for id, x := range parts {
		mark(x)
		if err := insertCost(tx, id, now, head, x); err != nil {
			return err
		}
	}
	q := currentBudget(versions).Policy
	if !q.Enforce || !growth || kind == "slot_budget" || strings.HasPrefix(kind, "reconciliation_") {
		return nil
	}
	_, end := q.month(now)
	if ambiguous || q.Expires.Before(end) || now.Before(currentBudget(versions).At) {
		return ErrDenied
	}
	report, e := costReport(tx, versions, now, now, "", true)
	if e != nil || report.Unknown != 0 {
		return ErrDenied
	}
	for _, r := range report.Budgets {
		if affected[r.Scope] && r.Spent+r.Reserved > r.Limit {
			return ErrDenied
		}
	}
	return nil
}
func insertCost(tx *sql.Tx, id string, now time.Time, head int64, x billingPart) error {
	raw, e := json.Marshal(x)
	if e != nil {
		return e
	}
	_, e = tx.Exec("INSERT INTO cost_intervals(charge,starts,seq,detail,digest) VALUES(?,?,?,?,?)", id, now.UnixMilli(), head, raw, fleetHash([]any{id, now.UnixMilli(), x}))
	return e
}

type CostLine struct {
	Host, Repository, Group, Workflow, Phase, RateVersion string
	SlotMillis                                            int64
	Micros                                                *int64
	PriorHalf, RecentHalf                                 int64
	raw, prior                                            big.Int
}
type BudgetBalance struct {
	Scope                             string
	Spent, Reserved, Limit, Remaining int64
	Warning                           bool
}
type PriceNote struct {
	ID, Source, Corrects string
	At                   time.Time
}
type CostReport struct {
	Residency            []Residency
	ResidencyUnavailable bool

	Version                                int       `json:"version"`
	At                                     time.Time `json:"observed_at"`
	Until                                  time.Time `json:"valid_until"`
	Currency                               string
	Start, Through, End, CoverageStart     time.Time
	Lines                                  []*CostLine
	History                                []PriceNote
	Budgets                                []BudgetBalance
	Spent, PriorHalf, RecentHalf, Reserved int64
	RoundingResidual                       int64
	SuccessfulRuns, Unknown                int
	PerSuccess                             *float64
	Projection                             *[2]int64
	Revision                               string
	CSV                                    string `json:"csv,omitempty"`
}
type costKey struct{ host, repo, group, workflow, phase, revision string }
type billedRun struct {
	attempt int64
	bad     bool
}

// Completion is an outcome even if the metered interval is empty.
func (fact guardedDirJobFact) billableOutcome(workflow string) bool {
	job := fact.Job.Attempt
	return !fact.StartedAt.IsZero() && !fact.CompletedAt.Before(fact.StartedAt) && job.Attempt > 0 && job.RunID > 0 && strconv.FormatInt(job.WorkflowID, 10) == workflow
}

const microsDivisor = 3600000

func money(raw *big.Int, roundUp bool) (int64, error) {
	var div, rem big.Int
	div.QuoRem(raw, big.NewInt(microsDivisor), &rem)
	if roundUp && rem.Sign() > 0 {
		div.Add(&div, big.NewInt(1))
	}
	if !div.IsInt64() || div.Sign() < 0 || div.Int64() > 8e15 {
		return 0, ErrDenied
	}
	return div.Int64(), nil
}
func addRaw(raw *big.Int, n, rate int64) {
	raw.Add(raw, new(big.Int).Mul(big.NewInt(n), big.NewInt(rate)))
}
func slotsMillis(ms, slots int64) (int64, error) {
	if ms < 0 || slots <= 0 || ms > 9e15/slots {
		return 0, ErrDenied
	}
	return ms * slots, nil
}
func splitPriceVersions(vs []BudgetVersion) (out []BudgetVersion) {
	for _, v := range vs {
		if v.Policy.Correct == "" {
			out = append(out, v)
			continue
		}
		for i, x := range out {
			if x.ID == v.Policy.Correct {
				out[i].Policy.Rates = v.Policy.Rates
				out[i].Policy.Source = v.Policy.Source
			}
		}
	}
	return
}

func costReport(tx *sql.Tx, vs []BudgetVersion, now, period time.Time, scope string, gate bool) (CostReport, error) {
	out := CostReport{Version: 1, At: now, Until: now.Add(time.Minute)}
	latest := currentBudget(vs)
	if latest.ID == "" {
		return out, ErrDenied
	}
	q := latest.Policy
	start, end := q.month(period)
	if start.After(now) {
		return out, ErrDenied
	}
	out.Start, out.Through, out.End, out.Currency = start, end, end, q.Currency
	if now.Before(end) {
		out.Through = now
	}
	versions := splitPriceVersions(vs)
	out.CoverageStart = versions[0].At
	if start.After(out.CoverageStart) {
		out.CoverageStart = start
	}
	if out.CoverageStart.After(out.Through) {
		return out, ErrDenied
	}
	for _, v := range vs {
		if !v.At.After(out.Through) || v.Policy.Correct != "" {
			out.History = append(out.History, PriceNote{v.ID, v.Policy.Source, v.Policy.Correct, v.At})
		}
	}
	from, until := start.UnixMilli(), out.Through.UnixMilli()
	midpoint := (out.CoverageStart.UnixMilli() + until) / 2
	rows, e := readCosts(tx, from, until+1, false)
	if e != nil {
		return out, e
	}
	if !gate {
		owners, err := originalUsageByCharge(tx, rows)
		if err == nil {
			out.Residency, err = residencyByPeriod(rows, owners, scope, out.Start, out.Through)
		}
		out.ResidencyUnavailable = err != nil
	}
	var hasJobs bool
	if !gate && tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE name='guarded_dir_job_events')").Scan(&hasJobs) != nil {
		return out, ErrDenied
	}
	byKey := map[costKey]*CostLine{}
	runs := map[string]billedRun{}
	var total, reserve big.Int
	spentBy := map[string]*big.Int{}
	reservedBy := map[string]*big.Int{}
	add := func(dest map[string]*big.Int, x costPeriod, n, rate int64) {
		for _, k := range []string{"repository/" + x.Repo, "group/" + x.Group} {
			if dest[k] == nil {
				dest[k] = new(big.Int)
			}
			addRaw(dest[k], n, rate)
		}
	}
	jobCache := map[string]guardedDirJobFact{}
	for _, x := range rows {
		if scope != "" && scope != "repository/"+x.Repo {
			continue
		}
		a, z := max(from, x.From), until
		if x.End != 0 {
			z = min(z, x.End)
		}
		if x.End == 0 && now.Before(end) {
			n, e := slotsMillis(end.UnixMilli()-until, x.Slots)
			if e != nil {
				return out, e
			}
			rate := q.Rates[x.Host]
			if rate <= 0 || q.Expires.Before(end) || x.Repo == "" {
				out.Unknown++
			} else {
				addRaw(&reserve, n, rate)
				add(reservedBy, x, n, rate)
			}
		}
		if a >= z {
			continue
		}
		fact, cached := jobCache[x.Request]
		if hasJobs && x.Request != "" && !cached {
			var bad guardedDirJobFact
			ambiguous, err := readDirJob(tx, x.Request, "conflict", &bad)
			if err != nil {
				return out, err
			}
			if !ambiguous {
				if _, err = readDirJob(tx, x.Request, "completed", &fact); err != nil {
					return out, err
				}
			}
			jobCache[x.Request] = fact
		}
		execStart, execEnd := fact.StartedAt.UnixMilli(), fact.CompletedAt.UnixMilli()
		job := fact.Job.Attempt
		complete := fact.billableOutcome(x.Workflow)
		if complete && execEnd >= from && execEnd < end.UnixMilli() && execEnd <= until {
			k := fleetHash([]any{x.Repo, job.Source, job.WorkflowID, job.RunID})
			prev := runs[k]
			if job.Attempt > prev.attempt {
				prev = billedRun{attempt: job.Attempt}
			}
			if job.Attempt == prev.attempt && fact.Conclusion != "success" {
				prev.bad = true
			}
			runs[k] = prev
		}
		for i, v := range versions {
			l, r := max(a, v.At.UnixMilli()), z
			if i+1 < len(versions) {
				r = min(r, versions[i+1].At.UnixMilli())
			}
			if l >= r {
				continue
			}
			boundaries := []int64{l, r}
			for _, k := range []int64{execStart, execEnd, v.Policy.Expires.UnixMilli()} {
				if k > l && k < r {
					boundaries = append(boundaries, k)
				}
			}
			slices.Sort(boundaries)
			for i, b := range boundaries[1:] {
				left := boundaries[i]
				if b <= left {
					continue
				}
				phase := x.Phase
				if complete && left >= execStart && b <= execEnd && phase != "held" {
					switch {
					case fact.Conclusion != "success" && job.Attempt > 1:
						phase = "failed_retry"
					case fact.Conclusion != "success":
						phase = "failure"
					case job.Attempt > 1:
						phase = "retry"
					default:
						phase = "useful_success"
					}
				}
				rate := v.Policy.Rates[x.Host]
				if left >= v.Policy.Expires.UnixMilli() {
					rate = 0
				}
				if gate && x.Repo == "" {
					out.Unknown++
				}
				id := v.ID
				if rate <= 0 {
					id += "/unknown"
				}
				k := costKey{x.Host, x.Repo, x.Group, x.Workflow, phase, id}
				line := byKey[k]
				if line == nil {
					line = &CostLine{Host: k.host, Repository: k.repo, Group: k.group, Workflow: k.workflow, Phase: k.phase, RateVersion: k.revision}
					byKey[k] = line
				}
				n, err := slotsMillis(b-left, x.Slots)
				if err != nil || line.SlotMillis > 9e15-n {
					return out, ErrDenied
				}
				line.SlotMillis += n
				if rate <= 0 {
					out.Unknown++
					continue
				}
				addRaw(&line.raw, n, rate)
				addRaw(&total, n, rate)
				add(spentBy, x, n, rate)
				earlier, _ := slotsMillis(max(0, min(b, midpoint)-left), x.Slots)
				addRaw(&line.prior, earlier, rate)
			}
		}
	}
	for _, v := range runs {
		if !v.bad {
			out.SuccessfulRuns++
		}
	}
	full, e := money(&total, true)
	if e != nil {
		return out, e
	}
	out.Reserved, e = money(&reserve, true)
	if e != nil {
		return out, e
	}
	for k, x := range byKey {
		if !strings.HasSuffix(k.revision, "/unknown") {
			n, err := money(&x.raw, false)
			if err != nil {
				return out, err
			}
			x.Micros = &n
			x.PriorHalf, _ = money(&x.prior, false)
			x.RecentHalf = n - x.PriorHalf
			out.Spent += n
			out.PriorHalf += x.PriorHalf
			out.RecentHalf += x.RecentHalf
		}
		if scope != "" {
			x.Host = "host-" + fleetHash([]string{scope, x.Host, vs[0].ID})[:12]
		}
		out.Lines = append(out.Lines, x)
	}
	out.RoundingResidual = full - out.Spent
	sort.Slice(out.Lines, func(i, j int) bool { return fleetHash(out.Lines[i]) < fleetHash(out.Lines[j]) })
	for _, v := range versions {
		if v.At.Before(end) && !v.At.After(now) {
			q = v.Policy
		}
	}
	for k, n := range q.Limits {
		if scope != "" && k != scope {
			continue
		}
		balance := BudgetBalance{Scope: k, Limit: n}
		if amount := spentBy[k]; amount != nil {
			balance.Spent, e = money(amount, true)
			if e != nil {
				return out, e
			}
		}
		if amount := reservedBy[k]; amount != nil {
			balance.Reserved, e = money(amount, true)
			if e != nil {
				return out, e
			}
		}
		balance.Remaining = n - balance.Spent
		balance.Warning = out.Unknown > 0 || balance.Spent+balance.Reserved >= (n*int64(q.Threshold)+99)/100
		out.Budgets = append(out.Budgets, balance)
	}
	sort.Slice(out.Budgets, func(i, j int) bool { return out.Budgets[i].Scope < out.Budgets[j].Scope })
	if out.SuccessfulRuns > 0 && out.Unknown == 0 {
		cost := float64(out.Spent) / float64(out.SuccessfulRuns)
		out.PerSuccess = &cost
	}
	elapsed := until - out.CoverageStart.UnixMilli()
	if elapsed >= 86400000 && out.Unknown == 0 && out.CoverageStart.Equal(start) {
		extra := 2 * float64(end.UnixMilli()-until) / float64(elapsed)
		lo, hi := min(out.PriorHalf, out.RecentHalf), max(out.PriorHalf, out.RecentHalf)
		if float64(hi)*extra+float64(out.Spent) <= 8e15 {
			out.Projection = &[2]int64{out.Spent + int64(extra*float64(lo)), out.Spent + int64(extra*float64(hi))}
		}
	}
	return out, nil
}

func (s *SQLiteStore) Chargeback(ctx context.Context, scope, month string) (CostReport, error) {
	var report CostReport
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		versions, err := billingVersions(tx)
		if err != nil || len(versions) == 0 {
			return ErrDenied
		}
		now := s.now().UTC()
		period := now
		if month != "" {
			period, err = time.Parse("2006-01", month)
			if err != nil {
				return ErrDenied
			}
			period = period.AddDate(0, 0, 1)
		}
		report, err = costReport(tx, versions, now, period, scope, false)
		return err
	})
	if e != nil {
		return report, e
	}
	report.Revision = fleetHash([]any{report.Lines, report.History, report.Budgets, report.SuccessfulRuns, report.Residency, report.ResidencyUnavailable})
	var b strings.Builder
	w := csv.NewWriter(&b)
	write := func(values ...string) {
		for i, value := range values {
			if strings.ContainsAny(value, "\r\n\t") || strings.HasPrefix(strings.TrimSpace(value), "=") || strings.HasPrefix(strings.TrimSpace(value), "+") || strings.HasPrefix(strings.TrimSpace(value), "-") || strings.HasPrefix(strings.TrimSpace(value), "@") {
				values[i] = "'" + value
			}
		}
		_ = w.Write(values)
	}
	write("month", "currency", "host", "repository", "group", "workflow", "phase", "rate_version", "slot_ms", "micros")
	for _, x := range report.Lines {
		amount := "unknown"
		if x.Micros != nil {
			amount = fmt.Sprint(*x.Micros)
		}
		write(report.Start.Format("2006-01"), report.Currency, x.Host, x.Repository, x.Group, x.Workflow, x.Phase, x.RateVersion, fmt.Sprint(x.SlotMillis), amount)
	}
	w.Flush()
	report.CSV = b.String()
	return report, w.Error()
}

func (s *SQLiteStore) BillingEnabled(ctx context.Context) bool {
	return s.readTransaction(ctx, func(tx *sql.Tx) error {
		ok, e := costIntervals.check(tx, false)
		if e != nil || !ok {
			return ErrDenied
		}
		return nil
	}) == nil
}
