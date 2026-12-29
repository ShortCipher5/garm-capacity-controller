package admission

import (
	"context"
	"database/sql"
	"slices"
	"time"
)

type SharingPolicy struct {
	Version  int              `json:"version"`
	Group    string           `json:"group"`
	Host     string           `json:"host"`
	Duration int64            `json:"duration_seconds"`
	Window   int64            `json:"window_seconds"`
	Shares   map[string]Share `json:"repositories"`
}
type Share struct {
	Normal    int64 `json:"normal"`
	Protected int64 `json:"protected"`
	Lend      bool  `json:"lend"`
	Burst     int64 `json:"max_burst"`
}

var loans = observationCatalog{"lane_loans", []string{
	`CREATE TABLE lane_loans(lane TEXT PRIMARY KEY REFERENCES guarded_dir_lane_reservations(lane_id), seq INTEGER UNIQUE NOT NULL REFERENCES audit(sequence), lender TEXT NOT NULL, borrower TEXT NOT NULL, started INTEGER NOT NULL, expires INTEGER NOT NULL, window_end INTEGER NOT NULL, revision INTEGER NOT NULL, returned INTEGER) STRICT`,
	`CREATE INDEX loan_window ON lane_loans(window_end)`,
	`CREATE TRIGGER loan_keep BEFORE DELETE ON lane_loans BEGIN SELECT RAISE(ABORT,'permanent loan'); END`,
}}

type Loan struct {
	Lender   string    `json:"lender"`
	Borrower string    `json:"borrower"`
	Pool     string    `json:"pool"`
	Host     string    `json:"host"`
	Start    int64     `json:"started"`
	Expires  int64     `json:"expires"`
	Window   int64     `json:"window_end"`
	Returned int64     `json:"returned,omitempty"`
	Revision int64     `json:"revision"`
	Size     Resources `json:"size"`
	Seconds  int64     `json:"resource_seconds_multiplier"`
}

func loanCatalog(tx *sql.Tx) (bool, error) {
	ok, e := loans.check(tx, false)
	if e != nil {
		return false, e
	}
	var n, expected int64
	if tx.QueryRow("SELECT count(*) FROM audit WHERE kind='share_loan'").Scan(&expected) != nil || ok && tx.QueryRow("SELECT count(*) FROM lane_loans").Scan(&n) != nil || n != expected {
		return false, ErrDenied
	}
	return ok, nil
}
func loanHistory(tx *sql.Tx, now time.Time) ([]Loan, error) {
	ok, e := loanCatalog(tx)
	if e != nil || !ok {
		return nil, e
	}
	rows, e := tx.Query(`SELECT l.lender,l.borrower,r.pool,r.host,l.started,l.expires,l.window_end,coalesce(l.returned,0),l.revision,
 s.cpu,s.ram,s.disk,s.runners,r.state,a.kind,a.request_key,l.lane
 FROM lane_loans l LEFT JOIN guarded_dir_lane_reservations r ON r.lane_id=l.lane
 LEFT JOIN guarded_dir_lane_resources s ON s.lane_id=l.lane LEFT JOIN audit a ON a.sequence=l.seq
 WHERE l.returned IS NULL OR l.seq IN (SELECT seq FROM lane_loans WHERE returned IS NOT NULL ORDER BY seq DESC LIMIT 256)
 ORDER BY l.seq DESC LIMIT 769`)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	var out []Loan
	for rows.Next() {
		var v Loan
		var state, kind, key, id string
		if rows.Scan(&v.Lender, &v.Borrower, &v.Pool, &v.Host, &v.Start, &v.Expires, &v.Window, &v.Returned, &v.Revision, &v.Size.CPU, &v.Size.RAM, &v.Size.Disk, &v.Size.Runners, &state, &kind, &key, &id) != nil || kind != "share_loan" || key != id || (state == "released") != (v.Returned != 0) || v.Start > now.Unix() || len(out) >= 768 {
			return nil, ErrDenied
		}
		end := v.Returned
		if end == 0 {
			end = now.Unix()
		}
		v.Seconds = max(0, end-v.Start)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (p *SharingPolicy) valid() bool {
	if p == nil {
		return true
	}
	if p.Version != 1 || p.Host == "" || p.Group == "" || p.Duration < 60 || p.Duration > 86400 || p.Window < p.Duration || p.Window > 604800 || len(p.Shares) < 2 || len(p.Shares) > 16 {
		return false
	}
	var lend, burst int64
	for id, x := range p.Shares {
		if !routeUUID(id) || x.Normal < 1 || x.Normal > 1000 || x.Protected < 0 || x.Protected > x.Normal || x.Burst < 0 || x.Burst > 16 || x.Lend && x.Protected == x.Normal {
			return false
		}
		if x.Lend {
			lend += x.Normal - x.Protected
		}
		burst = max(burst, x.Burst)
	}
	for _, x := range p.Shares {
		available := lend
		if x.Lend {
			available -= x.Normal - x.Protected
		}
		if x.Burst > available {
			return false
		}
	}
	return burst > 0
}

// One sharing domain is one physical host and one exact outer/subdivision
// membership. No pool or repository can promise its share in another domain.
func validateSharing(tx *sql.Tx, p BrokerPolicy, act *Tier1ActivationSpec) error {
	c := p.Sharing
	if c == nil {
		return nil
	}
	if !c.valid() || act == nil || !act.ConcurrentDirPools {
		return ErrDenied
	}
	cfg, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return e
	}
	profiles, e := sqliteBrokerPoolProfiles(tx)
	if e != nil {
		return e
	}
	g, e := indexGroups(p)
	if e != nil {
		return e
	}
	group := g.groups[c.Group]
	if group.ID == "" || group.ParentID != "" || !slices.Contains(group.Hosts, c.Host) {
		return ErrDenied
	}
	found := 0
	var normal int64
	var profile, sub string
	var size Resources
	for _, r := range p.Repositories {
		x, ok := c.Shares[r.ID]
		if !ok {
			continue
		}
		if x.Normal+x.Burst > r.MaxRunners || x.Normal+x.Burst > int64(len(r.Pools)) {
			return ErrDenied
		}
		found++
		normal += x.Normal
		for _, pool := range r.Pools {
			k := pool.ID
			b, ok := act.CommissionedBirthScope(k)
			q := profiles[k]
			if !ok || b.Scope.Host != c.Host || b.Scope.RepositoryID != r.ID || g.byPool[k] != c.Group || q.Repository != r.ID || pool.MaxRunners < 1 || !slices.Contains(cfg.Pools[k].Hosts, c.Host) || scopeSlots(q.Resources, cfg.Pools[k].Budget) < 1 {
				return ErrDenied
			}
			if profile == "" {
				profile, sub, size = q.SizeProfile, g.subdivision[k], q.Resources
			}
			if profile != q.SizeProfile || size != q.Resources || sub != g.subdivision[k] {
				return ErrDenied
			}
		}
	}
	if found != len(c.Shares) || normal > scopeSlots(size, cfg.Global, cfg.Hosts[c.Host].Budget, group.Limit) {
		return ErrDenied
	}
	if h := cfg.Hosts[c.Host]; heavyCharge(h, size) > 0 && normal > h.FairUse.HeavyMax {
		return ErrDenied
	}
	for _, id := range []string{c.Group, sub} {
		if id != "" {
			gr := g.groups[id]
			if !slices.Contains(gr.Hosts, c.Host) || normal > scopeSlots(size, gr.Limit) {
				return ErrDenied
			}
			if n, ok := gr.ProfileLimits[profile]; ok && normal > n {
				return ErrDenied
			}
		}
	}
	return nil
}

const activeLoanCount = "SELECT count(*) FROM lane_loans WHERE borrower=? AND (returned IS NULL OR window_end>? OR started>?)"

type LendingFence struct {
	Free     map[string]bool
	Until    time.Time
	Revision int64
}
type lendingCheck struct {
	proof LendingFence
	loan  *Loan
}

func (c *SharingPolicy) selectLoan(tx *sql.Tx, shared *sharedAdmission, policy BrokerPolicy, r DirLaneReservation, now time.Time, check *lendingCheck) error {
	if c == nil {
		return nil
	}
	repo := shared.accounting(r.Pool).Repository
	x, ok := c.Shares[repo]
	if !ok || shared.runners[repo] < x.Normal {
		return nil
	}
	if check == nil || x.Burst == 0 || r.GroupID != c.Group || r.Host != c.Host || check.proof.Revision != policy.Revision || !now.Before(check.proof.Until) || shared.runners[repo] >= x.Normal+x.Burst {
		return laneWaitReason("normal_share")
	}
	history, e := loanHistory(tx, now)
	if e != nil {
		return e
	}
	lent := map[string]int64{}
	var count int64
	// Count the entire applicable window even if older than the displayed sample.
	if len(history) > 0 && tx.QueryRow(activeLoanCount, repo, now.Unix(), now.Unix()-c.Window).Scan(&count) != nil {
		return ErrDenied
	}
	if len(history) >= 767 {
		return laneWaitReason("fairness_window")
	}
	for _, l := range history {
		if l.Returned == 0 {
			lent[l.Lender]++
		}
		if l.Borrower == repo && (l.Returned == 0 || l.Window > now.Unix() || l.Start > now.Unix()-c.Window) {

			if l.Returned == 0 && now.Unix() >= l.Expires {
				return laneWaitReason("repayment_due")
			}
		}
	}
	if count >= x.Burst || lent[repo] > 0 {
		return laneWaitReason("fairness_window")
	}
	var lenders []string
	for id, y := range c.Shares {
		if id == repo || !y.Lend || !check.proof.Free[id] || max(y.Protected, shared.runners[id])+lent[id] >= y.Normal {
			continue
		}
		lenders = append(lenders, id)
	}
	slices.Sort(lenders)
	if len(lenders) == 0 {
		return laneWaitReason("no_idle_lender")
	}
	check.loan = &Loan{Lender: lenders[0], Borrower: repo, Start: now.Unix(), Expires: now.Unix() + c.Duration, Window: now.Unix() + c.Window, Revision: policy.Revision}
	shared.repoLimits[repo] = min(shared.hard[repo], x.Normal+x.Burst)
	return nil
}
func (l *Loan) record(tx *sql.Tx, lane string, seq int64) error {
	if l == nil {
		return nil
	}
	if _, err := loans.check(tx, true); err != nil {
		return err
	}
	_, e := tx.Exec("INSERT INTO lane_loans VALUES(?,?,?,?,?,?,?,?,NULL)", lane, seq, l.Lender, l.Borrower, l.Start, l.Expires, l.Window, l.Revision)
	return e
}
func returnLoan(tx *sql.Tx, key string, now time.Time) error {
	ok, e := loanCatalog(tx)
	if e != nil || !ok {
		return e
	}
	_, e = tx.Exec(`UPDATE lane_loans SET returned=? WHERE returned IS NULL AND lane IN (SELECT lane_id FROM guarded_dir_lane_reservations WHERE state='released' AND request_key=?)`, now.Unix(), key)
	return e
}

type SharingView struct {
	Preview    map[string]string `json:"without_lending_by_pool"`
	Version    int               `json:"version"`
	At         time.Time         `json:"observed_at"`
	Until      time.Time         `json:"valid_until"`
	Revision   int64             `json:"revision"`
	Policy     *SharingPolicy    `json:"sharing"`
	Usage      map[string]int64  `json:"charged"`
	Hard       map[string]int64  `json:"hard_repository_limits"`
	Pools      map[string]int64  `json:"pool_limits"`
	Groups     []ServerGroup     `json:"groups"`
	Host       Resources         `json:"host_budget"`
	Fleet      Resources         `json:"fleet_budget"`
	Loans      []Loan            `json:"loans"`
	Waits      []FleetLaneWait   `json:"denials"`
	Preference []string          `json:"repayment_order"`
	Disabled   map[string]int64  `json:"without_lending_slots"`
}

func (s *SQLiteStore) Sharing(ctx context.Context) (SharingView, error) {
	var result SharingView
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var v ForecastLedger
		if err := s.effectiveForecastTx(ctx, tx, &v); err != nil {
			return err
		}
		x := SharingView{Version: 1, At: v.At, Until: v.At.Add(30 * time.Second), Revision: v.Policy.Revision, Policy: v.Policy.Sharing, Usage: map[string]int64{}, Hard: map[string]int64{}, Pools: map[string]int64{}, Groups: v.Policy.Groups, Fleet: v.Config.Global, Disabled: map[string]int64{}}
		var err error
		x.Loans, err = loanHistory(tx, v.At)
		if err != nil {
			return err
		}
		for _, r := range v.Policy.Repositories {
			x.Hard[r.ID] = r.MaxRunners
			for _, p := range r.Pools {
				x.Pools[p.ID] = p.MaxRunners
			}
		}
		for _, q := range v.Charges {
			if p, ok := v.Profiles[q.Pool]; ok {
				x.Usage[p.Repository] += q.Size.Runners
			}
		}
		if c := x.Policy; c != nil {
			x.Host = v.Config.Hosts[c.Host].Budget
			x.Preview = map[string]string{}
			for _, route := range v.Scopes.Scopes {
				if r, ok := c.Shares[route.RepositoryID]; ok {
					route.RepositoryLimit = min(route.RepositoryLimit, r.Normal)
					reason := v.ForecastConstraint(route, v.Charges)
					if reason == "" {
						reason = "eligible on current budgets"
					}
					x.Preview[route.PoolID] = reason
				}
			}
			for id, r := range c.Shares {
				x.Disabled[id] = max(0, min(r.Normal, x.Hard[id])-x.Usage[id])
			}
		}
		for i := len(x.Loans) - 1; i >= 0; i-- {
			l := x.Loans[i]
			if l.Returned == 0 && !slices.Contains(x.Preference, l.Lender) {
				x.Preference = append(x.Preference, l.Lender)
			}
		}
		exists, err := dirLaneTableExists(tx)
		if err != nil {
			return err
		}
		waits, err := readFleetLaneWaits(tx, exists, v.At)
		if err != nil {
			return err
		}
		x.Waits = *waits
		result = x
		return nil
	})
	return result, e
}
