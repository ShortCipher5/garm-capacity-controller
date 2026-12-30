package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

type RecoveryEntryView struct {
	Kind       string `json:"kind"`
	Charge     string `json:"charge"`
	Host       string `json:"host"`
	Pool       string `json:"pool"`
	Request    string `json:"request,omitempty"`
	Allocation string `json:"allocation,omitempty"`
	Original   string `json:"original,omitempty"`
	Stage      string `json:"stage"`
	Owner      string `json:"owner"`
	Reason     string `json:"reason"`
	Review     string `json:"review,omitempty"`
}
type RecoveryJob struct {
	Target   RecoveryEntryView `json:"target"`
	Intent   string            `json:"intent"`
	Revision string            `json:"revision"`
	State    string            `json:"state"`
	At       time.Time         `json:"at"`
	Next     time.Time         `json:"next,omitzero"`
	Attempts int               `json:"attempts"`
	Result   string            `json:"result"`
	Release  string            `json:"release,omitempty"`
}
type RecoveryView struct {
	Receipt    *RecoveryJob       `json:"receipt,omitempty"`
	ObservedAt time.Time          `json:"observed_at"`
	Revision   string             `json:"revision"`
	Evidence   []RecoveryEvidence `json:"evidence"`

	Generation uint64              `json:"generation"`
	Candidates []RecoveryEntryView `json:"candidates"`
	Jobs       []RecoveryJob       `json:"jobs"`
	History    []RecoveryJob       `json:"history"`
	Unmatched  int                 `json:"unmatched"`
	Offset     int                 `json:"offset"`
	Total      int                 `json:"total"`
}
type RecoveryCommand struct {
	Generation uint64 `json:"generation"`
	Operation  string `json:"operation"`
	Action     string `json:"action"`
	Review     string `json:"review"`
	Allocation string `json:"allocation"`
	Offset     int    `json:"offset,omitempty"`
}

func recoveryOriginal(tx *sql.Tx, act Tier1ActivationRecord, gen uint64, r RecoveryEntryView) (GuardedDirRoute, GuardedDirDrainTarget, error) {
	pin, _, e := readDirGeneration(tx.QueryRow("SELECT serial,allocation_sha,payload,payload_sha FROM guarded_dir_generations WHERE allocation_sha=?", r.Allocation))
	a := pin.Allocation
	if e != nil || !pin.ValidDeployed() || !a.Staged() || a.Digest() != r.Allocation || a.RequestKey != r.Request || a.Host != r.Host || a.GARMPoolID != r.Pool || !guardedDirRouteMatches(act, pin, "", nil) {
		return pin, GuardedDirDrainTarget{}, ErrDenied
	}
	target, req, e := readDirDrainTarget(tx, pin, gen)
	if e != nil || target.Original.Digest() != r.Original || req.Key != r.Charge || target.Original.PreStart.Allocation != a {
		return pin, target, ErrDenied
	}
	return pin, target, nil
}
func recoveryCandidate(tx *sql.Tx, c OutstandingCharge, act Tier1ActivationRecord, gen uint64, now time.Time) RecoveryEntryView {
	r := RecoveryEntryView{Kind: c.Kind, Charge: c.ID, Host: c.Host, Pool: c.Pool, Stage: c.Stage, Owner: c.Owner, Reason: c.Evidence}
	if l := c.Lane; l != nil {
		r.Request = l.RequestKey
		r.Allocation = l.Allocation
		r.Original = l.Original
	}
	old := !c.Since.IsZero() && now.Sub(c.Since) >= 30*time.Minute
	switch {
	case c.Condition == "conflict":
		r.Reason = "Conflicting ownership. Reconcile original identities."
	case c.Condition == "ownership":
		r.Reason = "Candidate orphan. Establish ownership and authoritative retirement."
	case c.State == "failed":
		r.Reason = "Failed provisioning. Inspect original host and provider journals."
	case c.State == "unknown" && c.Stage != "completed":
		r.Reason = "Ambiguous acknowledgement. Read the exact original operation."
	case c.Lane != nil && c.Lane.Stage == "completed":
		r.Owner = "Host owner"
		r.Reason = "Completed job. Verify original ownership and drain before retrying retirement."
		if _, _, e := recoveryOriginal(tx, act, gen, r); e == nil {
			r.Review = fleetHash([]any{"resume-retirement/v1", act.Spec.LineageID, gen, r})
		} else {
			r.Reason = "Escalate. Original route, assignment or completion proof unavailable."
		}
	case c.Stage == "create":
		r.Reason = "Creation outcome unconfirmed. Recover only the original provider receipt."
	case old && (c.Stage == "started" || c.State == "idle"):
		r.Reason = "Possibly stale registration. Check late assignments and independently fence intake."
	case old && (c.Kind == "lane" || c.Kind == "grant" || c.State == "reserved" || c.State == "creating"):
		r.Reason = "Possibly abandoned. Inspect the original reservation and host journal."
	case c.Stage == "assigned":
		r.Reason = "Assigned work remains protected until verified completion."
	}
	return r
}

func recoveryLatest(tx *sql.Tx, gen uint64, id string) (RecoveryJob, error) {
	var j RecoveryJob
	if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
		return j, e
	}
	var b []byte
	e := tx.QueryRow("SELECT document FROM operator_journal WHERE kind='runner_recovery' AND scope=? AND generation=? ORDER BY seq DESC LIMIT 1", id, gen).Scan(&b)
	if e == sql.ErrNoRows {
		return j, nil
	}
	if e != nil || json.Unmarshal(b, &j) != nil || j.Target.Allocation != id || j.Attempts < 0 || j.Attempts > 5 {
		return j, ErrDenied
	}
	return j, nil
}
func recoveryWrite(tx *sql.Tx, gen uint64, actor, op string, j RecoveryJob, now time.Time) error {
	j.Revision = op
	j.At = now.UTC()
	_, e := appendOperator(tx, now, gen, op, actor, "runner_recovery", j.Target.Allocation, j.State, j)
	return e
}
func recoveryJobs(tx *sql.Tx, gen uint64, history bool) ([]RecoveryJob, error) {
	list := []RecoveryJob{}
	if ok, e := operatorJournal.check(tx, false); e != nil || !ok {
		return list, e
	}
	q := `SELECT document FROM operator_journal WHERE seq IN (SELECT max(seq) FROM operator_journal WHERE kind='runner_recovery' AND generation=? GROUP BY scope) AND subject!='released' ORDER BY seq LIMIT 257`
	if history {
		q = `SELECT document FROM operator_journal WHERE kind='runner_recovery' AND generation=? ORDER BY seq DESC LIMIT 100`
	}
	rows, e := tx.Query(q, gen)
	if e != nil {
		return nil, e
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		var j RecoveryJob
		if rows.Scan(&raw) != nil || json.Unmarshal(raw, &j) != nil || len(list) >= 256 {
			return nil, ErrDenied
		}
		list = append(list, j)
	}
	return list, rows.Err()
}
func (s *SQLiteStore) RecoveryPlan(ctx context.Context, gen uint64, actor string, offset int) (RecoveryView, error) {
	return s.RecoveryReadback(ctx, gen, actor, offset, "")
}

// RecoveryReadback reads the original operation even when the bounded
// history has moved on. Missing receipts never establish non-execution.
func (s *SQLiteStore) RecoveryReadback(ctx context.Context, gen uint64, actor string, offset int, operation string) (RecoveryView, error) {
	v := RecoveryView{Generation: gen, Offset: offset, Candidates: []RecoveryEntryView{}}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen || !tier1RoleAuthorized(act, Tier1RoleOperator, actor) || offset < 0 {
			return ErrDenied
		}
		if operation != "" {
			if !nonZeroDigest(operation) {
				return ErrDenied
			}
			if v.Receipt, e = recoveryReceipt(tx, gen, actor, operation); e != nil {
				return e
			}
		}
		if v.Jobs, e = recoveryJobs(tx, gen, false); e != nil {
			return e
		}
		if v.History, e = recoveryJobs(tx, gen, true); e != nil {
			return e
		}
		config, ready, epoch, _, e := sqliteMetadata(tx)
		if e != nil {
			return e
		}
		v.ObservedAt = s.now().UTC()
		state := OutstandingView{ObservedAt: v.ObservedAt}
		charges, e := outstandingRows(tx, &state)
		if e != nil {
			return e
		}
		v.Unmatched = state.UnmatchedLanes
		slices.SortFunc(charges, func(a, b OutstandingCharge) int { return strings.Compare(a.Kind+a.ID, b.Kind+b.ID) })
		for _, c := range charges {
			if c.Condition == "accounted" {
				continue
			}
			if v.Total >= offset && len(v.Candidates) < 100 {
				candidate := recoveryCandidate(tx, c, act, gen, state.ObservedAt)
				v.Candidates = append(v.Candidates, candidate)
				v.Evidence = append(v.Evidence, recoveryEvidence(c, candidate, config, ready, v.ObservedAt, act.Spec.LineageID))
			}
			v.Total++
		}
		v.Revision, e = recoveryPageRevision(tx, act.Spec.LineageID, v, epoch, ready, charges)
		return e
	})
	return v, err
}
func (s *SQLiteStore) ControlRecovery(ctx context.Context, actor string, c RecoveryCommand) error {
	if !nonZeroDigest(c.Allocation) || !nonZeroDigest(c.Operation) || !nonZeroDigest(c.Review) {
		return ErrDenied
	}
	env := Tier1WriterEnvelope{Role: Tier1RoleOperator, CallerFingerprint: actor, Generation: c.Generation, OperationID: c.Operation, OpKind: "runner_recovery", RequestDigest: fleetHash(c)}
	_, _, _, e := s.ExecuteActiveTier1Mutation(ctx, env, false, func(tx *sql.Tx, act Tier1ActivationRecord, auth Tier1WriterAuthorityState) ([]byte, error) {
		j, e := recoveryLatest(tx, c.Generation, c.Allocation)
		if e != nil {
			return nil, e
		}
		now := s.now()
		switch c.Action {
		case "start":
			if j.State != "" {
				return nil, ErrDenied
			}
			jobs, e := recoveryJobs(tx, c.Generation, false)
			if e != nil || len(jobs) >= 256 {
				return nil, ErrDenied
			}
			v := OutstandingView{ObservedAt: now}
			charges, e := outstandingRows(tx, &v)
			if e != nil || v.UnmatchedLanes != 0 {
				return nil, ErrDenied
			}
			for _, charge := range charges {
				if charge.Lane == nil || charge.Lane.Allocation != c.Allocation {
					continue
				}
				r := recoveryCandidate(tx, charge, act, auth.Generation, now)
				if r.Review != c.Review || j.Intent != "" {
					return nil, ErrDenied
				}
				j = RecoveryJob{Target: r, Intent: c.Operation, State: "queued", Result: "Approved for fresh inventory and original-owner readback"}
			}
			if j.Intent == "" {
				return nil, ErrDenied
			}
		case "pause":
			if j.Revision != c.Review || j.State == "released" {
				return nil, ErrDenied
			}
			j.State, j.Result = "paused", "No new dispatch. Already claimed work may finish."
		case "resume":
			if j.Revision != c.Review || j.State != "paused" && j.State != "escalated" {
				return nil, ErrDenied
			}
			if j.Attempts >= 5 {
				j.Attempts = 0
			}
			j.State, j.Result = "queued", "Operator requested fresh verification"
		default:
			return nil, ErrDenied
		}
		return nil, recoveryWrite(tx, c.Generation, actor, c.Operation, j, now)
	})
	return e
}

func verifiedRecoveryRelease(tx *sql.Tx, r RecoveryEntryView) string {
	proof := fleetLaneRelease(tx, FleetLaneObservation{Host: r.Host, Pool: r.Pool, RequestKey: r.Request})
	if proof == nil || proof.Allocation != r.Allocation || proof.Original != r.Original || proof.StockRequest != r.Charge {
		return ""
	}
	claim, e := readDirRetirementClaim(tx, r.Charge, "delete")
	var count int
	if e != nil || claim.Target.Original.Digest() != r.Original || !nonZeroDigest(claim.Dispatch) || tx.QueryRow("SELECT count(*) FROM audit WHERE kind=? AND request_key=?", dirReleaseAudit, r.Charge).Scan(&count) != nil || count != 1 {
		return ""
	}
	return proof.Receipt
}

// RecoveryNext journals an attempt before any external work. A restart first
// reads the canonical terminal proof, including after a lost owner response.
func (s *SQLiteStore) RecoveryNext(ctx context.Context, gen uint64) (RecoveryJob, error) {
	var selected RecoveryJob
	e := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen {
			return ErrDenied
		}
		jobs, e := recoveryJobs(tx, gen, false)
		if e != nil {
			return e
		}
		now := s.now()
		for _, j := range jobs {
			if receipt := verifiedRecoveryRelease(tx, j.Target); receipt != "" {
				j.State, j.Result, j.Release = "released", "Verified canonical release", receipt
			} else if j.State == "paused" || j.State == "escalated" || now.Before(j.Next) {
				continue
			} else if j.Attempts >= 5 {
				j.State, j.Result = "escalated", "Retry limit reached. Inspect original journals."
			} else if _, _, e := recoveryOriginal(tx, act, gen, j.Target); e != nil {
				j.State, j.Result = "escalated", "Ownership, completion or route conflict"
			} else {
				j.Attempts++
				j.State, j.Result = "checking", "Collecting post-barrier inventory"
				j.Next = now.Add(2 * time.Minute)
			}
			op := fleetHash([]any{j.Revision, j.State, j.Attempts})
			if j.State == "checking" {
				selected = j
				selected.Revision = op
			}
			return recoveryWrite(tx, gen, auth.AuthorityID, op, j, now)
		}
		return nil
	})
	return selected, e
}

// Only an existing deployed route with a fresh owner observation after the
// new reconciliation may notify its original owner. No direct release here.
func (s *SQLiteStore) RecoveryOriginal(ctx context.Context, gen uint64, j RecoveryJob) (GuardedDirRoute, GuardedDirDrainTarget, error) {
	var pin GuardedDirRoute
	var target GuardedDirDrainTarget
	e := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen {
			return ErrDenied
		}
		pin, target, e = recoveryOriginal(tx, act, gen, j.Target)
		return e
	})
	return pin, target, e
}
func (s *SQLiteStore) ClaimRecovery(ctx context.Context, gen uint64, j RecoveryJob, epoch int64, owner nativeidentity.OwnerEpochObservation) (RecoveryJob, error) {
	var claimed RecoveryJob
	e := s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen {
			return ErrDenied
		}
		latest, e := recoveryLatest(tx, gen, j.Target.Allocation)
		if e != nil || latest.State != "checking" || latest.Revision != j.Revision {
			return ErrDenied
		}
		j = latest
		pin, _, e := recoveryOriginal(tx, act, gen, j.Target)
		if e != nil {
			return e
		}
		now := s.now()
		c, ready, current, _, e := sqliteMetadata(tx)
		if e != nil || !ready || epoch <= 0 || epoch != current || !now.Before(j.Next) || !sqliteObservationsFresh(c, now) || guardedDirOwnerCurrent(tx, now, act, pin, owner) != nil {
			return ErrDenied
		}
		if hold, e := guardedInventoryHold(tx); e != nil || hold != "" {
			return ErrDenied
		}
		// Re-project after the barrier. A new conflict, unmatched lane or
		// superseded charge invalidates the approval even on the same host.
		view := OutstandingView{ObservedAt: now}
		charges, e := outstandingRows(tx, &view)
		if e != nil || view.UnmatchedLanes != 0 {
			return ErrDenied
		}
		matches := 0
		for _, charge := range charges {
			if charge.Lane != nil && charge.Lane.Allocation == j.Target.Allocation {
				if recoveryCandidate(tx, charge, act, gen, now).Review != j.Target.Review {
					return ErrDenied
				}
				matches++
			}
		}
		if matches != 1 || !sqliteObservationsFresh(c, s.now()) {
			return ErrDenied
		}
		j.State, j.Result = "dispatch", "Resuming original retirement under owner intake and custody fences"
		j.Revision = fleetHash([]any{j.Revision, j.State, epoch})
		claimed = j
		return recoveryWrite(tx, gen, auth.AuthorityID, j.Revision, j, now)
	})
	return claimed, e
}
func (s *SQLiteStore) FinishRecovery(ctx context.Context, gen uint64, attempt RecoveryJob, result string, escalate bool) error {
	return s.transaction(ctx, func(tx *sql.Tx) error {
		_, auth, e := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if e != nil || auth.Generation != gen {
			return ErrDenied
		}
		j, e := recoveryLatest(tx, gen, attempt.Target.Allocation)
		if e != nil || j.Revision != attempt.Revision || (j.State != "checking" && j.State != "dispatch") {
			return ErrDenied
		}
		j.Result = result
		if receipt := verifiedRecoveryRelease(tx, j.Target); receipt != "" {
			j.State, j.Result, j.Release = "released", "Verified canonical release", receipt
		} else if escalate || j.Attempts >= 5 {
			j.State = "escalated"
		} else {
			j.State = "waiting"
			j.Next = s.now().Add((1 << uint(j.Attempts)) * 15 * time.Second)
		}
		return recoveryWrite(tx, gen, auth.AuthorityID, fleetHash([]any{j.Revision, j.State}), j, s.now())
	})
}
