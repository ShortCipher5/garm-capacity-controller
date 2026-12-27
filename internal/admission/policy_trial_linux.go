package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

type TrialRules struct {
	Mode       string    `json:"mode"`
	Site       string    `json:"site"`
	Principal  string    `json:"operator_fingerprint"`
	Target     string    `json:"target_repository"`
	Cap        string    `json:"cap_repository,omitempty"`
	Fields     []string  `json:"fields"`
	Expires    time.Time `json:"expires"`
	Minimum    int       `json:"minimum_per_repository"`
	Cooldown   int       `json:"cooldown_hours"`
	Delta      int       `json:"maximum_delta"`
	Concurrent int       `json:"maximum_concurrent"`
	Rollbacks  int       `json:"rollback_limit"`
}

func (r TrialRules) Valid(lineage, leaf string) bool {
	if !slices.Contains([]string{"observe", "recommend", "automate"}, r.Mode) || r.Site != evidenceDigest([]byte("fleet-document/v1/"+lineage)) || r.Principal != leaf || !routeUUID(r.Target) || r.Minimum < 3 || r.Minimum > 24 || r.Cooldown < 24 || r.Cooldown > 720 || r.Delta != 1 || r.Concurrent != 1 || r.Rollbacks != 1 || r.Expires.IsZero() || len(r.Fields) == 0 {
		return false
	}
	for i, f := range r.Fields {
		if !slices.Contains([]string{"weight", "placement", "max_runners"}, f) || slices.Contains(r.Fields[:i], f) || f == "max_runners" && !routeUUID(r.Cap) {
			return false
		}
	}
	return true
}

type TrialChange struct {
	Field  string `json:"field"`
	Scope  string `json:"scope"`
	Before string `json:"before"`
	After  string `json:"after"`
}

func (r TrialRules) Candidate(p BrokerPolicy, field string) (BrokerPolicy, TrialChange, bool) {
	change := TrialChange{Field: field}
	if !slices.Contains(r.Fields, field) || p.Sharing != nil {
		return p, change, false
	}
	p.Repositories = slices.Clone(p.Repositories)
	found := false
	for i, x := range p.Repositories {
		if x.ID == r.Target {
			found = true
		}
		switch {
		case field == "weight" && x.ID == r.Target && x.Weight < 1000000:
			p.Repositories[i].Weight++
			change.Scope = x.ID
			change.Before = trialNumber(int64(x.Weight))
			change.After = trialNumber(int64(x.Weight) + 1)
		case field == "max_runners" && x.ID == r.Cap && x.MaxRunners > 1:
			// A trial may narrow a repository ceiling, never lift a hard limit.
			p.Repositories[i].MaxRunners--
			change.Scope = x.ID
			change.Before = trialNumber(x.MaxRunners)
			change.After = trialNumber(x.MaxRunners - 1)
		}
	}
	if field == "placement" {
		change.Scope = "fleet"
		change.Before = p.Placement
		p.Placement = "balanced"
		if change.Before == "balanced" {
			p.Placement = "best_fit"
		}
		change.After = p.Placement
	}
	return p, change, found && change.Scope != "" && ValidateBrokerPolicy(p) == nil
}
func trialNumber(n int64) string { b, _ := json.Marshal(n); return string(b) }

type TrialMetrics struct {
	Completed int      `json:"completed"`
	Failed    int      `json:"failed"`
	P95       int64    `json:"p95_seconds"`
	Longest   int64    `json:"maximum_seconds"`
	Active    int64    `json:"oldest_queued_seconds"`
	Jobs      []string `json:"job_keys"`
	Mix       []string `json:"workload"`
}
type TrialWindow map[string]TrialMetrics
type TrialSample struct {
	At        time.Time   `json:"at"`
	Window    TrialWindow `json:"by_repository"`
	Seconds   int64       `json:"window_seconds"`
	Peak      int64       `json:"peak_pressure_bp"`
	Remaining Resources   `json:"fleet_remaining"`
}
type PolicyTrial struct {
	Rules      TrialRules  `json:"rules"`
	Generation uint64      `json:"generation"`
	Approval   string      `json:"approval"`
	Operation  string      `json:"operation"`
	Started    time.Time   `json:"started"`
	Ends       time.Time   `json:"ends"`
	Stopped    time.Time   `json:"stopped,omitzero"`
	Status     string      `json:"status"`
	Reason     string      `json:"reason"`
	Policy     int64       `json:"policy_revision"`
	Binding    string      `json:"binding"`
	Change     TrialChange `json:"owned"`
	Baseline   TrialSample `json:"baseline"`
	Holdout    TrialSample `json:"holdout"`
	Gain       [2]int64    `json:"p95_gain_seconds"`
	Risk       string      `json:"risk"`
	Actual     TrialSample `json:"actual"`
}

func (t PolicyTrial) Open() bool { return t.Status == "monitoring" || t.Status == "review_required" }

type trialLease struct {
	Approval string
	Until    time.Time
}

func latestTrial(tx *sql.Tx) (t PolicyTrial, e error) {
	ok, e := operatorJournal.check(tx, false)
	if e != nil || !ok {
		return t, e
	}
	var raw []byte
	var op string
	e = tx.QueryRow("SELECT document,operation FROM operator_journal WHERE kind='policy_trial' ORDER BY seq DESC LIMIT 1").Scan(&raw, &op)
	if e == sql.ErrNoRows {
		return t, nil
	}
	if e != nil || json.Unmarshal(raw, &t) != nil || t.Operation != op || !nonZeroDigest(t.Approval) || !slices.Contains([]string{"monitoring", "review_required", "withdrawn"}, t.Status) {
		return t, ErrDenied
	}
	return t, nil
}
func (s *SQLiteStore) PolicyTrial(ctx context.Context) (t PolicyTrial, e error) {
	e = s.readTransaction(ctx, func(tx *sql.Tx) error { var err error; t, err = latestTrial(tx); return err })
	return
}

func trialConflict(tx *sql.Tx, now time.Time) bool {
	t, e := sizingLatest(tx)
	if e != nil || t.Active() {
		return true
	}
	vote, e := predictionVote(tx)
	if e != nil || vote.Action == "approve" && now.Before(vote.Until) {
		return true
	}
	cases, e := readCases(tx, "", "", true)
	if e != nil {
		return true
	}
	for _, c := range cases {
		if c.State == "applied" && c.Until > now.Unix() {
			return true
		}
	}
	return false
}
func trialBinding(tx *sql.Tx, act Tier1ActivationRecord, p BrokerPolicy) (string, error) {
	cfg, _, _, _, e := sqliteMetadata(tx)
	if e != nil {
		return "", e
	}
	profiles, e := sqliteBrokerPoolProfiles(tx)
	if e != nil {
		return "", e
	}
	_, seq, e := fleetRecord(tx, "")
	if e != nil {
		return "", e
	}
	return fleetHash([]any{act.PayloadHash, PolicyRevision(cfg), profiles, p, seq}), nil
}
func (s *SQLiteStore) TrialInputs(ctx context.Context) (v ForecastLedger, binding string, conflict bool, workflows map[string]map[string]string, e error) {
	e = s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, _, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil {
			return err
		}
		if err = s.forecastLedgerTx(ctx, tx, &v); err != nil {
			return err
		}
		diff, _, err := fleetRecord(tx, "")
		if err != nil {
			return err
		}
		workflows = diff.After.Workflows
		conflict = trialConflict(tx, v.At)
		binding, err = trialBinding(tx, act, v.Policy)
		return err
	})
	return
}
func (s *SQLiteStore) TrialLive(id string) bool {
	l := s.trial.Load()
	return l != nil && l.Approval == id && s.now().Before(l.Until)
}
func (s *SQLiteStore) trialPolicy(tx *sql.Tx, p BrokerPolicy) (BrokerPolicy, error) {
	l := s.trial.Load()
	now := s.now()
	if l == nil || !now.Before(l.Until) {
		return p, nil
	}
	t, e := latestTrial(tx)
	if e != nil || t.Status != "monitoring" || l.Approval != t.Approval || t.Policy != p.Revision || now.Before(t.Started) || !now.Before(t.Ends) || trialConflict(tx, now) {
		return p, e
	}
	act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
	if e != nil || auth.Generation != t.Generation || auth.GrantsPaused {
		return p, e
	}
	pin, e := trialBinding(tx, act, p)
	if e != nil || pin != t.Binding {
		return p, e
	}
	next, delta, ok := t.Rules.Candidate(p, t.Change.Field)
	if !ok || delta != t.Change {
		return p, ErrDenied
	}
	return next, nil
}

func (s *SQLiteStore) StartPolicyTrial(ctx context.Context, leaf, op string, t PolicyTrial, head int64, expires time.Time) error {
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, Generation: t.Generation, OperationID: op, CallerFingerprint: leaf, OpKind: "policy_trial", RequestDigest: fleetHash(t), RequireSequence: true, ExpectedSequence: head}
	_, replay, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		now := s.now().UTC()
		old, e := latestTrial(tx)
		if e != nil || old.Open() || now.Before(old.Stopped.Add(time.Duration(max(t.Rules.Cooldown, old.Rules.Cooldown))*time.Hour)) || auth.GrantsPaused || !t.Rules.Valid(act.Spec.LineageID, leaf) || t.Rules.Mode != "automate" || now.Add(time.Hour).After(t.Rules.Expires) || !now.Before(expires) || trialConflict(tx, now) || t.Gain[0] <= 0 || t.Gain[1] <= 0 {
			return nil, ErrDenied
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil || p.Revision != t.Policy {
			return nil, ErrDenied
		}
		pin, e := trialBinding(tx, act, p)
		candidate, delta, ok := t.Rules.Candidate(p, t.Change.Field)
		if e != nil || pin != t.Binding || !ok || delta != t.Change || checkActivatedPolicy(tx, candidate, act.Spec) != nil {
			return nil, ErrDenied
		}
		if candidate.Targets != nil {
			cfg, _, _, _, err := sqliteMetadata(tx)
			if err != nil || checkTargetSlots(tx, candidate, cfg, &act.Spec) != nil {
				return nil, ErrDenied
			}
		}
		t.Approval, t.Operation, t.Started, t.Ends, t.Status = op, op, now, now.Add(time.Hour), "monitoring"
		_, e = appendOperator(tx, now, auth.Generation, op, leaf, "policy_trial", delta.Scope, op, t)
		return []byte("{}"), e
	}, func() error {
		if !s.now().Before(expires) {
			return ErrDenied
		}
		return nil
	})
	if e == nil && !replay {
		s.trial.Store(&trialLease{op, earlierTrial(expires, s.now().Add(35*time.Second))})
	}
	return e
}
func earlierTrial(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}
func (s *SQLiteStore) RenewTrial(id string, until time.Time) bool {
	l := s.trial.Load()
	now := s.now()
	return l != nil && l.Approval == id && now.Before(l.Until) && now.Before(until) && s.trial.CompareAndSwap(l, &trialLease{id, earlierTrial(until, now.Add(35*time.Second))})
}

// Dropping the local lease disables the override even when the journal
// cannot be updated. Only a fresh read can clear an unresolved operation.
func (s *SQLiteStore) DisableTrial(id string) {
	for {
		l := s.trial.Load()
		if l == nil || l.Approval != id || s.trial.CompareAndSwap(l, nil) {
			return
		}
	}
}
func (s *SQLiteStore) WithdrawTrial(ctx context.Context, gen uint64, leaf, op, id, reason string, sample TrialSample, ack bool, review string) error {
	s.DisableTrial(id)
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, Generation: gen, OperationID: op, CallerFingerprint: leaf, OpKind: "policy_withdraw", RequestDigest: fleetHash([]any{id, reason, ack, review})}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		t, e := latestTrial(tx)
		if e != nil || id != t.Approval || !t.Open() || ack != (t.Status == "review_required") {
			return nil, ErrDenied
		}
		p, e := sqliteBrokerPolicy(tx)
		if e != nil {
			return nil, e
		}
		pin, e := trialBinding(tx, act, p)
		if e != nil || ack && review != pin {
			return nil, ErrDenied
		}
		now := s.now().UTC()
		t.Status = "withdrawn"
		if !ack && (gen != t.Generation || pin != t.Binding || reason == "lease lost") {
			t.Status = "review_required"
		}
		if !ack {
			t.Actual = sample
			t.Reason = reason
			t.Stopped = now
		}
		t.Operation = op
		_, e = appendOperator(tx, now, gen, op, leaf, "policy_trial", t.Change.Scope, id, t)
		return []byte("{}"), e
	})
	return e
}
