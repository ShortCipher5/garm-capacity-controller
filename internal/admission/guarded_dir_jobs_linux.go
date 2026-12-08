//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const dirJobTable = `CREATE TABLE guarded_dir_job_events (
 request_key TEXT NOT NULL REFERENCES guarded_dir_charges(request_key),
 kind TEXT NOT NULL CHECK(kind IN ('assigned','completed','conflict')),
 payload TEXT NOT NULL CHECK(length(payload)>0 AND length(payload)<=4096),
 PRIMARY KEY(request_key,kind)
) STRICT`

func initDirJobs(tx *sql.Tx) error {
	schema := [][2]string{
		{"guarded_dir_job_events", dirJobTable},
		{"dir_job_no_update", "CREATE TRIGGER dir_job_no_update BEFORE UPDATE ON guarded_dir_job_events BEGIN SELECT RAISE(ABORT,'dir job evidence immutable'); END"},
		{"dir_job_no_delete", "CREATE TRIGGER dir_job_no_delete BEFORE DELETE ON guarded_dir_job_events BEGIN SELECT RAISE(ABORT,'dir job evidence permanent'); END"},
	}
	var count int
	if err := tx.QueryRow("SELECT count(*) FROM main.sqlite_schema WHERE tbl_name='guarded_dir_job_events' AND sql IS NOT NULL").Scan(&count); err != nil {
		return err
	}
	if count == 0 {
		for _, item := range schema {
			if _, err := tx.Exec(item[1]); err != nil {
				return err
			}
		}
	} else if count != len(schema) {
		return ErrGuardedDirLifecycle
	}
	for _, item := range schema {
		var exact string
		if tx.QueryRow("SELECT sql FROM main.sqlite_schema WHERE name=? AND tbl_name='guarded_dir_job_events'", item[0]).Scan(&exact) != nil || exact != item[1] {
			return ErrGuardedDirLifecycle
		}
	}
	return nil
}

type GuardedDirJobTarget struct {
	RequestKey  string
	OriginalSHA string
	Repository  string
	GitHubURL   string
	RunnerName  string
	RunnerID    int64
	KnownJobID  int64
}

type guardedDirJobFact struct {
	OriginalSHA string          `json:"original_sha256"`
	Job         cihealth.JobKey `json:"job"`
	RunnerID    int64           `json:"runner_id"`
	StartedAt   time.Time       `json:"started_at"`
	CompletedAt time.Time       `json:"completed_at"`
	Conclusion  string          `json:"conclusion,omitempty"`
	ObservedAt  time.Time       `json:"observed_at"`
}

func dirJobTarget(tx *sql.Tx, pin GuardedDirRoute, generation uint64) (GuardedDirJobTarget, error) {
	var out GuardedDirJobTarget
	req, err := guardedDirCharge(tx, pin, generation)
	if err != nil {
		return out, err
	}
	stock, err := readDirStockOrigin(tx, req.Key, pin.Allocation)
	if err != nil {
		return out, err
	}
	var original nativeidentity.DirIncarnation
	if readDirEvent(tx, req.Key, "started", &original) != nil || !original.Valid() ||
		original.PreStart.Allocation != pin.Allocation || original.PreStart.NativeName != stock.Runner.Name {
		return out, ErrGuardedDirLifecycle
	}
	if _, err := releaseRecord(tx, req.Key); !errors.Is(err, sql.ErrNoRows) {
		return out, ErrGuardedDirLifecycle
	}
	return GuardedDirJobTarget{
		RequestKey: req.Key, OriginalSHA: original.Digest(), Repository: pin.Allocation.RepositoryID,
		GitHubURL: stock.Runner.GitHubURL, RunnerName: stock.Runner.Name, RunnerID: stock.Runner.RunnerID,
	}, nil
}

// ReadGuardedDirJobTarget provides a discovery locator only. The stock
// registration and retained START identify the original whose job may be read.
func (s *SQLiteStore) ReadGuardedDirJobTarget(ctx context.Context, pin GuardedDirRoute, generation uint64) (GuardedDirJobTarget, error) {
	var out GuardedDirJobTarget
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() {
		return out, ErrGuardedDirLifecycle
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, "", nil) {
			return ErrGuardedDirLifecycle
		}
		out, err = dirJobTarget(tx, pin, generation)
		if err != nil {
			return err
		}
		var installed bool
		if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM main.sqlite_schema WHERE name='guarded_dir_job_events' AND type='table')").Scan(&installed); err != nil || !installed {
			return err
		}
		var known guardedDirJobFact
		found, err := readDirJob(tx, out.RequestKey, "assigned", &known)
		if err == nil && found && known.OriginalSHA == out.OriginalSHA && known.RunnerID == out.RunnerID {
			out.KnownJobID = known.Job.JobID
		}
		return err
	})
	return out, err
}

// RecordGuardedDirAssignment accepts the opaque exact-attempt GitHub receipt,
// so GARM's queue row or a caller-supplied runner ID cannot bind a job.
func (s *SQLiteStore) RecordGuardedDirAssignment(ctx context.Context, pin GuardedDirRoute, generation uint64,
	target GuardedDirJobTarget, source *demandrepair.CIHealthSource, assignment demandrepair.ActiveRunnerAssignment) error {
	return s.recordGuardedDirJob(ctx, pin, generation, target, source, func() (guardedDirJobFact, bool) {
		f, valid := assignment.Facts(source, target.Repository)
		return guardedDirJobFact{
			Job: cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: f.SourceID, RepositoryID: f.RepositoryID,
				WorkflowID: f.WorkflowID, RunID: f.RunID, Attempt: f.Attempt}, JobID: f.JobID},
			RunnerID: f.RunnerID, StartedAt: f.StartedAt, ObservedAt: f.ObservedAt,
		}, valid
	})
}

// RecordGuardedDirCompletion may be the first authenticated assignment
// evidence if a short job finished between polls. It confers no intake fence.
func (s *SQLiteStore) RecordGuardedDirCompletion(ctx context.Context, pin GuardedDirRoute, generation uint64,
	target GuardedDirJobTarget, source *demandrepair.CIHealthSource, completion demandrepair.ExactJobCompletion) error {
	return s.recordGuardedDirJob(ctx, pin, generation, target, source, func() (guardedDirJobFact, bool) {
		f, valid := completion.Facts(source)
		return guardedDirJobFact{Job: f.Job, RunnerID: f.RunnerID, StartedAt: f.StartedAt, CompletedAt: f.CompletedAt,
			Conclusion: f.Conclusion, ObservedAt: f.ObservedAt}, valid
	})
}

// The retained START claim predates any execution by the original runner.
// A freshly fetched GitHub receipt can describe an older job.
func guardedDirJobStartClaimAt(tx *sql.Tx, key string) (time.Time, error) {
	var count int
	var raw string
	if err := tx.QueryRow("SELECT count(*), COALESCE(min(recorded_at),'') FROM audit WHERE kind=? AND request_key=?",
		dirStartClaimAudit, key).Scan(&count, &raw); err != nil || count != 1 {
		return time.Time{}, ErrGuardedDirLifecycle
	}
	at, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || at.IsZero() {
		return time.Time{}, ErrGuardedDirLifecycle
	}
	return at, nil
}

func (s *SQLiteStore) recordGuardedDirJob(ctx context.Context, pin GuardedDirRoute, generation uint64,
	target GuardedDirJobTarget, source *demandrepair.CIHealthSource, observe func() (guardedDirJobFact, bool)) error {
	if !s.ActiveTier1WriterBound() || ctx == nil || !pin.Valid() || !pin.Allocation.Staged() || source == nil {
		return ErrGuardedDirLifecycle
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		act, auth, err := s.loadActiveTier1ActivationAndAuthorityTx(tx, true)
		if err != nil || auth.Generation != generation || !guardedDirRouteMatches(act, pin, "", nil) {
			return ErrGuardedDirLifecycle
		}
		current, err := dirJobTarget(tx, pin, generation)
		target.KnownJobID = 0
		if err != nil || current != target {
			return ErrGuardedDirLifecycle
		}
		startClaimAt, err := guardedDirJobStartClaimAt(tx, target.RequestKey)
		if err != nil {
			return err
		}
		f, valid := observe()
		now := s.now()
		key := f.Job.Attempt
		if !valid || !nativeJobObservationFresh(f.ObservedAt, now) || f.RunnerID != target.RunnerID ||
			key.Source != source.SourceID() || key.WorkflowID <= 0 || key.RunID <= 0 || key.Attempt <= 0 ||
			f.Job.JobID <= 0 || f.StartedAt.Before(startClaimAt) || f.ObservedAt.Before(f.StartedAt) ||
			!f.CompletedAt.IsZero() && (f.CompletedAt.Before(f.StartedAt) || f.ObservedAt.Before(f.CompletedAt) || f.Conclusion == "") ||
			!slices.ContainsFunc(source.Repositories(), func(r demandrepair.CIRepository) bool {
				return r.GarmID == target.Repository && r.GitHubID == key.RepositoryID &&
					"https://"+r.Host+"/"+r.Owner+"/"+r.Name == target.GitHubURL
			}) {
			return ErrGuardedDirLifecycle
		}
		if err := initDirJobs(tx); err != nil {
			return err
		}
		f.OriginalSHA = target.OriginalSHA
		return retainDirJob(tx, target.RequestKey, f, now)
	})
}

func retainDirJob(tx *sql.Tx, key string, fact guardedDirJobFact, now time.Time) error {
	var prior guardedDirJobFact
	assigned, err := readDirJob(tx, key, "assigned", &prior)
	if err != nil {
		return err
	}
	if assigned && (prior.Job != fact.Job || prior.OriginalSHA != fact.OriginalSHA ||
		prior.RunnerID != fact.RunnerID || !prior.StartedAt.Equal(fact.StartedAt)) {
		return appendDirJob(tx, key, "conflict", fact, now)
	}
	if !assigned {
		first := fact
		first.CompletedAt, first.Conclusion = time.Time{}, ""
		if err := appendDirJob(tx, key, "assigned", first, now); err != nil {
			return err
		}
	}
	if fact.CompletedAt.IsZero() {
		return nil
	}
	finished, err := readDirJob(tx, key, "completed", &prior)
	if err != nil {
		return err
	}
	if finished {
		if !fact.CompletedAt.Equal(prior.CompletedAt) || fact.Conclusion != prior.Conclusion {
			return appendDirJob(tx, key, "conflict", fact, now)
		}
		return nil
	}
	return appendDirJob(tx, key, "completed", fact, now)
}

func appendDirJob(tx *sql.Tx, key, kind string, fact guardedDirJobFact, now time.Time) error {
	raw, err := json.Marshal(fact)
	if err != nil {
		return err
	}
	result, err := tx.Exec("INSERT INTO guarded_dir_job_events VALUES(?,?,?) ON CONFLICT(request_key,kind) DO NOTHING", key, kind, string(raw))
	if err != nil {
		return err
	}
	rows, err := result.RowsAffected()
	if err != nil || rows == 0 {
		return err
	}
	return sqliteAudit(tx, "dir_job_"+kind, key, now)
}

func readDirJob(tx *sql.Tx, key, kind string, out *guardedDirJobFact) (bool, error) {
	var raw string
	err := tx.QueryRow("SELECT payload FROM guarded_dir_job_events WHERE request_key=? AND kind=?", key, kind).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	var fact guardedDirJobFact
	if err != nil || json.Unmarshal([]byte(raw), &fact) != nil {
		return false, ErrGuardedDirLifecycle
	}
	canonical, err := json.Marshal(fact)
	if err != nil || string(canonical) != raw {
		return false, ErrGuardedDirLifecycle
	}
	*out = fact
	return true, nil
}
