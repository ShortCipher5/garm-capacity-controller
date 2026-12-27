package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

type SizingConfig struct {
	Mode       string `json:"mode"`
	Repository string `json:"repository"`
	Workflow   string `json:"workflow"`
	From       string `json:"from_pool"`
	To         string `json:"to_pool"`
}

func (c SizingConfig) Valid() bool {
	n, e := strconv.ParseInt(c.Workflow, 10, 64)
	return e == nil && n > 0 && strconv.FormatInt(n, 10) == c.Workflow && routeUUID(c.Repository) && routeUUID(c.From) && routeUUID(c.To) && c.From != c.To && (c.Mode == "metrics" || c.Mode == "recommend" || c.Mode == "trial")
}

type SizingRoute struct {
	SizingConfig `json:"scope"`
	Until        int64 `json:"until"`
}
type SizingEvidence struct {
	Runs     []string       `json:"runs"`
	Excluded map[string]int `json:"excluded"`
	Failures int            `json:"failures"`
	Gaps     int            `json:"gaps"`
	Risks    int            `json:"risks"`
	Peak     Resources      `json:"peak"`
	Coverage int64          `json:"minimum_coverage_percent"`
	P95      int64          `json:"p95_ms"`
	Last     time.Time      `json:"latest"`
}
type SizingTrial struct {
	SizingConfig
	Source       string         `json:"source"`
	Numeric      string         `json:"numeric_repository"`
	Baseline     SizingEvidence `json:"baseline"`
	Observed     SizingEvidence `json:"observed"`
	Before       Resources      `json:"before"`
	After        Resources      `json:"after"`
	FromRevision int64          `json:"from_revision"`
	ToRevision   int64          `json:"to_revision"`
	Policy       int64          `json:"policy"`
	Binding      string         `json:"binding"`
	Approval     string         `json:"approval"`
	Generation   uint64         `json:"generation"`
	Started      time.Time      `json:"started"`
	Ended        time.Time      `json:"ended,omitzero"`
	Reason       string         `json:"reason"`
}
type SizingView struct {
	Generation uint64       `json:"generation"`
	Config     SizingConfig `json:"config"`
	Latest     SizingTrial  `json:"latest"`
	Proposal   SizingTrial  `json:"proposal"`
	Review     string       `json:"review,omitempty"`
	Savings    *Resources   `json:"savings,omitempty"`
	Status     string       `json:"status"`
	head       int64
}
type sizingLease struct {
	operation string
	until     time.Time
}

func (t SizingTrial) Active() bool { return t.Approval != "" && t.Ended.IsZero() }
func sizingLatest(tx *sql.Tx) (t SizingTrial, err error) {
	if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
		return t, e
	}
	var raw []byte
	e := tx.QueryRow("SELECT document FROM operator_journal WHERE kind='sizing' ORDER BY seq DESC LIMIT 1").Scan(&raw)
	if e == sql.ErrNoRows {
		return t, nil
	}
	if e != nil || json.Unmarshal(raw, &t) != nil || !nonZeroDigest(t.Approval) || !t.SizingConfig.Valid() {
		return t, ErrDenied
	}
	return t, nil
}
func sizingBinding(act Tier1ActivationRecord, c Config, p map[string]BrokerPoolProfile, cfg SizingConfig) string {
	return fleetHash([]any{act.PayloadHash, PolicyRevision(c), p[cfg.From].Sequence, p[cfg.To].Sequence})
}
func (s *SQLiteStore) planningSizing(tx *sql.Tx, v BrokerGrantState) (*SizingRoute, error) {
	l := s.sizingLease.Load()
	now := s.now()
	if l == nil || !now.Before(l.until) || !v.Ready {
		return nil, nil
	}
	t, e := sizingLatest(tx)
	if e != nil {
		return nil, e
	}
	if !t.Active() || t.Approval != l.operation || t.Policy != v.Policy.Revision || now.Before(t.Started) || !now.Before(t.Started.Add(24*time.Hour)) {
		return nil, nil
	}
	act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if e != nil || auth.Generation != t.Generation || sizingBinding(act, v.Config, v.PoolProfiles, t.SizingConfig) != t.Binding {
		return nil, e
	}
	return &SizingRoute{t.SizingConfig, min(l.until.Unix(), t.Started.Add(24*time.Hour).Unix())}, nil
}

func sizingEvidence(rows []DirJobHistoryRow, profile BrokerPoolProfile, after time.Time) SizingEvidence {
	x := SizingEvidence{Coverage: 100, Excluded: map[string]int{}}
	counts := map[int64]int{}
	var ms []int64
	for _, r := range rows {
		if r.Job.Attempt.Attempt == 1 {
			counts[r.Job.Attempt.RunID]++
		}
	}
	for _, r := range rows {
		run := r.Job.Attempt.RunID
		switch {
		case r.Pool != profile.Pool || r.Revision != profile.Sequence || r.Resources != profile.Resources || r.Profile != profile.SizeProfile:
			x.Excluded["other mapping or revision"]++
			continue
		case !after.IsZero() && r.StartedAt.Before(after):
			x.Excluded["before trial"]++
			continue
		case r.CompletedAt.IsZero():
			x.Excluded["unfinished"]++
			continue
		case r.Job.Attempt.Attempt != 1:
			if !after.IsZero() && (r.Conclusion != "success" || r.Usage == nil || r.Usage.Risks != 0) {
				x.Gaps++
			}
			x.Excluded["retry"]++
			continue
		case counts[run] != 1:
			x.Excluded["non-independent run"]++
			x.Gaps++
			continue
		case r.Timeline["lane_reserved"].IsZero() || r.Timeline["lane_reserved"].Before(after):
			x.Excluded["unmatched or earlier admission"]++
			x.Gaps++
			continue
		}
		if r.Conclusion != "success" {
			x.Failures++
		}
		u := r.Usage
		if u != nil && u.Risks != 0 {
			x.Risks++
		}
		if u == nil || u.Job != r.Job || u.Window <= 0 || u.CPU == nil || u.RAM == nil || u.DiskUsed == nil || !u.DiskSupported || !u.RiskKnown || u.Samples < 3 || u.RAM.Samples != u.Samples || u.DiskUsed.Samples != u.Samples || u.Sampling.CadenceGaps != 0 {
			x.Excluded["incomplete CPU, memory, disk or risk data"]++
			x.Gaps++
			continue
		}
		coverage := int64(100 * float64(u.CPU.Coverage.Duration-u.MaxReadBracket) / float64(u.Window))
		x.Coverage = min(x.Coverage, max(0, coverage))
		if coverage < 90 || u.CPU.PeakIntervalMilliCPU > 1<<52 {
			x.Gaps++
			x.Excluded["low coverage or invalid peak"]++
			continue
		}
		x.Peak.CPU = max(x.Peak.CPU, int64(u.CPU.PeakIntervalMilliCPU)+1)
		x.Peak.RAM = max(x.Peak.RAM, int64((u.RAM.SampleMax-min(u.RAM.SampleMax, 1))>>20)+1)
		x.Peak.Disk = max(x.Peak.Disk, int64((u.DiskUsed.SampleMax-min(u.DiskUsed.SampleMax, 1))>>20)+1)
		x.Runs = append(x.Runs, strconv.FormatInt(run, 10))
		ms = append(ms, r.CompletedAt.Sub(r.StartedAt).Milliseconds())
		if r.CompletedAt.After(x.Last) {
			x.Last = r.CompletedAt
		}
	}
	if len(ms) > 0 {
		slices.Sort(ms)
		x.P95 = ms[(95*len(ms)-1)/100]
	} else {
		x.Coverage = 0
	}
	return x
}
func sizingHeadroom(peak, target Resources) bool {
	return peak.CPU*5 <= target.CPU*4 && peak.RAM*5 <= target.RAM*4 && peak.Disk*5 <= target.Disk*4
}
func sizingSmaller(a, b Resources) bool {
	return a != b && a.Runners == 1 && b.Runners == 1 && b.Disk > 0 && b.CPU > 0 && b.RAM > 0 && b.CPU <= a.CPU && b.RAM <= a.RAM && b.Disk <= a.Disk && b.CPU*2 >= a.CPU && b.RAM*2 >= a.RAM && b.Disk*2 >= a.Disk
}

type SizingInput struct {
	Config        SizingConfig
	Generation    uint64
	Actor, Source string
	Repositories  []demandrepair.CIRepository
	Routes        TeamRoutes
}

func (s *SQLiteStore) ReadSizing(ctx context.Context, in SizingInput) (SizingView, error) {
	c := in.Config
	v := SizingView{Generation: in.Generation, Config: c}
	var ledger ForecastLedger
	var binding string
	var delegated bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || !c.Valid() || auth.Generation != in.Generation || !tier1RoleAuthorized(act, Tier1RoleOperator, in.Actor) {
			return ErrDenied
		}
		if v.Latest, e = sizingLatest(tx); e != nil {
			return e
		}
		if e = s.forecastLedgerTx(ctx, tx, &ledger); e != nil {
			return e
		}
		binding = sizingBinding(act, ledger.Config, ledger.Profiles, c)
		doc, _, e := fleetRecord(tx, "")
		if e != nil {
			return e
		}
		delegated = doc.After.Workflows[c.Repository][c.Workflow] != ""
		return nil
	})
	if err != nil {
		return v, err
	}
	v.head = ledger.Head
	now := ledger.At
	a, b := ledger.Profiles[c.From], ledger.Profiles[c.To]
	var repo demandrepair.CIRepository
	for _, r := range in.Repositories {
		if r.GarmID == c.Repository {
			repo = r
		}
	}
	numeric := strconv.FormatInt(repo.GitHubID, 10)
	wf, _ := strconv.ParseInt(c.Workflow, 10, 64)
	stop := func(reason string) (SizingView, error) { v.Status = reason; return v, nil }
	if repo.GitHubID <= 0 || in.Source == "" || a.Repository != c.Repository || b.Repository != c.Repository {
		return stop("Missing approved source or current mapping")
	}
	rows, limited, e := s.GuardedDirJobEvidence(ctx, cihealth.TrendScope{Source: in.Source, RepositoryID: repo.GitHubID, WorkflowID: wf}, repo, now)
	if e != nil {
		return v, e
	}
	t := SizingTrial{SizingConfig: c, Source: in.Source, Numeric: numeric, Generation: in.Generation, Before: a.Resources, After: b.Resources, FromRevision: a.Sequence, ToRevision: b.Sequence, Policy: ledger.Policy.Revision, Binding: binding}
	t.Baseline = sizingEvidence(rows, a, time.Time{})
	v.Proposal = t
	if v.Latest.Active() {
		p := &v.Latest
		if p.SizingConfig != c || p.Binding != binding || p.Source != in.Source || p.Numeric != numeric || p.Generation != in.Generation || p.Policy != t.Policy {
			return stop("Policy, source or mapping changed")
		}
		p.Observed = sizingEvidence(rows, b, p.Started)
		x := p.Observed
		if x.Failures > 0 || x.Risks > 0 || !sizingHeadroom(x.Peak, p.After) {
			return stop("Failure or resource regression")
		}
		if len(x.Runs) >= 3 && x.P95*4 > p.Baseline.P95*5 {
			return stop("Duration regression above 25%")
		}
		if x.Gaps > 0 {
			return stop("Incomplete outcome evidence")
		}
		if now.Sub(p.Baseline.Last) > 7*24*time.Hour {
			return stop("Baseline evidence expired")
		}
		if now.Before(p.Started) || now.Sub(p.Started) >= 24*time.Hour {
			return stop("Trial window ended")
		}
	}
	if c.Mode == "metrics" {
		return stop("Metrics only")
	}
	if limited || !ledger.Ready || delegated {
		return stop("Limited history, unavailable inventory or explicit workflow policy")
	}
	var from, to FleetScopeRow
	for _, r := range ledger.Scopes.Scopes {
		if r.Status != "placements_enabled" || !slices.Contains(in.Routes[r.PoolID], c.Workflow) {
			continue
		}
		if r.PoolID == c.From {
			from = r
		}
		if r.PoolID == c.To {
			to = r
		}
	}
	if from.Host == "" || from.Host != to.Host || from.GroupID != to.GroupID || a.Execution.Arch != b.Execution.Arch || a.Execution.Image != b.Execution.Image || a.Execution.Type != b.Execution.Type || a.SourceIdentity != b.SourceIdentity || !sizingSmaller(a.Resources, b.Resources) {
		return stop("Require enabled same-host, group, source and image with reductions of at most 50%")
	}
	if v.Latest.Active() {
		return stop("Monitoring")
	}
	x := t.Baseline
	if len(x.Runs) < 10 || x.Gaps > 0 || x.Failures > 0 || x.Risks > 0 || x.P95 <= 0 || now.Sub(x.Last) > 7*24*time.Hour {
		return stop("Require ten recent independent successes with risk and resource coverage")
	}
	if !sizingHeadroom(x.Peak, b.Resources) {
		return stop("Less than 20% free at measured peaks")
	}
	v.Savings = &Resources{CPU: a.Resources.CPU - b.Resources.CPU, RAM: a.Resources.RAM - b.Resources.RAM, Disk: a.Resources.Disk - b.Resources.Disk}
	if c.Mode == "recommend" {
		return stop("Recommendation only")
	}
	if !v.Latest.Ended.IsZero() && now.Sub(v.Latest.Ended) < 7*24*time.Hour {
		return stop("Seven-day cooldown")
	}
	v.Review = fleetHash([]any{"sizing/v1", t, v.Latest.Approval})
	return stop("Eligible for one 24-hour trial")
}

func (s *SQLiteStore) ApproveSizing(ctx context.Context, in SizingInput, op, review string) error {
	v, e := s.ReadSizing(ctx, in)
	if e != nil || v.Review == "" || v.Review != review {
		return ErrDenied
	}
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, CallerFingerprint: in.Actor, Generation: in.Generation, OperationID: op, OpKind: "sizing_trial", RequestDigest: review, ExpectedSequence: v.head, RequireSequence: true}
	_, _, _, e = s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		p, e := sqliteBrokerPolicy(tx)
		if prior, err := latestTrial(tx); err != nil || prior.Open() {
			return nil, ErrDenied
		}
		if e != nil || p.Revision != v.Proposal.Policy {
			return nil, ErrDenied
		}
		if e = s.replaceBrokerPolicyTx(ctx, tx, p, nil, true, &act.Spec); e != nil {
			return nil, e
		}
		t := v.Proposal
		t.Policy++
		t.Started, t.Approval, t.Reason = s.now().UTC(), op, "Approved with automatic rollback"
		_, e = appendOperator(tx, t.Started, auth.Generation, op, in.Actor, "sizing", t.Repository, t.Workflow, t)
		return nil, e
	})
	return e
}

// The only owned change is an expiring route override. Never restore a
// previous policy document over another operator's intervening changes.
func (s *SQLiteStore) MonitorSizing(ctx context.Context, in SizingInput, cancel string) error {
	v, e := s.ReadSizing(ctx, in)
	if e != nil {
		s.sizingLease.Store(nil)
		return e
	}
	t := v.Latest
	if !t.Active() {
		s.sizingLease.Store(nil)
		return nil
	}
	if cancel != "" {
		if t.Approval != cancel {
			return ErrDenied
		}
		v.Status = "Operator stopped trial"
	}
	if v.Status == "Monitoring" {
		s.sizingLease.Store(&sizingLease{t.Approval, s.now().Add(90 * time.Second)})
		return nil
	}
	s.sizingLease.Store(nil)
	if in.Generation != t.Generation && cancel == "" {
		return ErrDenied
	}
	op := fleetHash([]string{"sizing-stop", t.Approval, v.Status})
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, CallerFingerprint: in.Actor, Generation: in.Generation, OperationID: op, OpKind: "sizing_stop", RequestDigest: fleetHash(t)}
	_, _, _, e = s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		latest, e := sizingLatest(tx)
		if e != nil || latest.Approval != t.Approval || !latest.Active() {
			return nil, ErrDenied
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return nil, e
		}
		if t.Policy == p.Revision {
			if e = s.replaceBrokerPolicyTx(ctx, tx, p, nil, true, &act.Spec); e != nil {
				return nil, e
			}
		}
		t.Ended, t.Reason = s.now().UTC(), v.Status
		_, e = appendOperator(tx, t.Ended, auth.Generation, op, in.Actor, "sizing", t.Repository, t.Workflow, t)
		return nil, e
	})
	return e
}
