package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
)

// The external witness pins the exact snapshot and expected outcomes. No
// signing capability, deployment access or host credentials belong here.
type witnessRecord struct {
	Revision string       `json:"revision"`
	Snapshot string       `json:"snapshot_sha256"`
	Jobs     []witnessJob `json:"jobs"`
}
type witnessJob struct {
	Binding    binding `json:"binding"`
	Source     string  `json:"source"`
	Repository int64   `json:"repository_id"`
	Workflow   int64   `json:"workflow_id"`
	Run        int64   `json:"run_id"`
	Attempt    int64   `json:"attempt"`
	Job        int64   `json:"job_id"`
	Runner     int64   `json:"runner_id"`
}
type jobEvent struct {
	Original   string          `json:"original_sha256"`
	Job        cihealth.JobKey `json:"job"`
	Runner     int64           `json:"runner_id"`
	Started    time.Time       `json:"started_at"`
	Completed  time.Time       `json:"completed_at"`
	Observed   time.Time       `json:"observed_at"`
	Conclusion string          `json:"conclusion"`
}

var errTurnover = errors.New("independent turnover evidence missing, inconsistent or unauthenticated")

func verifyTurnover(args []string, pair bool) error {
	required := 3
	if pair {
		required = 2
	}
	if len(args) != 5 {
		return errors.New("usage: checkrelease (--turnover|--pair) SNAPSHOT WITNESS.json REVISION PUBLIC_KEY_HEX SIGNATURE_HEX")
	}
	path, revision := args[0], args[2]
	raw, err := read(args[1], 32768)
	if err != nil {
		return err
	}
	key, e1 := hex.DecodeString(args[3])
	sig, e2 := hex.DecodeString(args[4])
	sha, e3 := hex.DecodeString(revision)
	if !ed25519key.ValidPublicKey(key) || revision != strings.ToLower(revision) || e1 != nil || e2 != nil || e3 != nil || len(key) != ed25519.PublicKeySize || len(sha) != 20 || revision == strings.Repeat("0", 40) || !ed25519.Verify(key, append([]byte("guarded-dir-turnover/v1\x00"), raw...), sig) {
		return errTurnover
	}
	var w witnessRecord
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&w) != nil || dec.Decode(new(any)) != io.EOF || len(w.Jobs) != required || w.Revision != revision {
		return errTurnover
	}
	// Require the precise field names and one value per field. UseNumber
	// preserves numeric job identifiers above the float64 exact range.
	encoded, err := json.Marshal(w)
	if err != nil {
		return errTurnover
	}
	var fields map[string]any
	ordered := json.NewDecoder(bytes.NewReader(encoded))
	ordered.UseNumber()
	if ordered.Decode(&fields) != nil {
		return errTurnover
	}
	canonical, err := json.Marshal(fields)
	if err != nil || !bytes.Equal(canonical, raw) {
		return errTurnover
	}
	for _, j := range w.Jobs {
		if strings.EqualFold(j.Binding.OwnerKey, args[3]) || strings.EqualFold(j.Binding.StorageKey, args[3]) || j.Source == "" || j.Repository <= 0 || j.Workflow <= 0 || j.Run <= 0 || j.Attempt <= 0 || j.Job <= 0 || j.Runner <= 0 {
			return errTurnover
		}
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return errTurnover
	}
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil || hex.EncodeToString(hash.Sum(nil)) != w.Snapshot {
		return errTurnover
	}
	var report bytes.Buffer
	err = withSnapshot(path, func(db *sql.DB) error {
		var previous int64
		var firstHost, firstPool, firstRepo, group string
		var generation uint64
		var count int
		if !pair && (db.QueryRow("SELECT count(*) FROM guarded_dir_lane_reservations").Scan(&count) != nil || count != 3) {
			return errTurnover
		}
		for i, j := range w.Jobs {
			for _, old := range w.Jobs[:i] {
				if j.Job == old.Job || j.Runner == old.Runner || j.Binding.OriginalSHA == old.Binding.OriginalSHA || j.Binding.RequestKey == old.Binding.RequestKey {
					return errTurnover
				}
			}
			err := inspect(db, j.Binding, func(r releaseRecord, digest, at string, seq int64) error {
				a := r.Original.PreStart.Allocation
				if i == 0 {
					firstHost, firstPool, firstRepo, group = a.Host, a.GARMPoolID, a.RepositoryID, a.GroupID
				}
				same := i != 1
				if (a.Host == firstHost) != same || (a.GARMPoolID == firstPool) != same || (a.RepositoryID == firstRepo) != same || a.GroupID != group || (j.Repository == w.Jobs[0].Repository) != same || j.Source != w.Jobs[0].Source {
					return errTurnover
				}
				var reserve, epoch int64
				var gen uint64
				err := db.QueryRow(`SELECT l.recorded_seq,l.epoch,l.generation FROM guarded_dir_lane_reservations l
 JOIN audit u ON u.sequence=l.recorded_seq AND u.kind='guarded_dir_lane_reserved' AND u.request_key=l.lane_id
 JOIN guarded_dir_grant_links g ON g.request_key=l.request_key
 JOIN guarded_dir_charges c ON c.allocation_sha=g.allocation_sha
 WHERE l.request_key=? AND l.state='released' AND l.host=? AND l.pool=? AND l.group_id=?
 AND l.repository_numeric_id=? AND l.workflow_definition_id=? AND l.workflow_job_id=? AND c.request_key=? AND c.allocation_sha=?`, a.RequestKey, a.Host, a.GARMPoolID, a.GroupID, j.Repository, j.Workflow, j.Job, r.Request.Key, a.Digest()).Scan(&reserve, &epoch, &gen)
				if i == 0 {
					generation = gen
				}
				if err != nil || gen == 0 || generation != gen || epoch < 1 || (!pair && epoch != int64(1+i/2)) || reserve <= previous || reserve >= seq {
					return errTurnover
				}
				var completed jobEvent
				if err := checkJob(db, j, r, reserve, seq, at, &completed); err != nil {
					return err
				}
				if pair {
					// Trials may follow earlier released epochs. Never ignore
					// an overlapping original or another reservation since A.
					if i == 0 {
						err := db.QueryRow(`SELECT count(*) FROM guarded_dir_lane_reservations l
 WHERE l.recorded_seq >= ? OR l.state <> 'released' OR NOT EXISTS (
 SELECT 1 FROM guarded_dir_grant_links g JOIN guarded_dir_charges c ON c.allocation_sha=g.allocation_sha
 JOIN audit u ON u.request_key=c.request_key AND u.kind='released_guarded_dir_original'
 WHERE g.request_key=l.request_key AND u.sequence < ?)`, reserve, reserve).Scan(&count)
						if err != nil || count != required {
							return errTurnover
						}
					}
					previous = seq
					return json.NewEncoder(&report).Encode(map[string]any{
						"controller": a.Controller, "host": a.Host, "boot": a.BootID, "pool": a.GARMPoolID, "group": a.GroupID,
						"started_at": completed.Started.UTC(), "completed_at": completed.Completed.UTC(),
						"reserve_sequence": reserve, "release_sequence": seq, "receipt": digest, "released_at": at,
						"allocation": a.Digest(), "original": j.Binding.OriginalSHA,
					})
				}
				previous = seq
				fmt.Fprintf(&report, "job=%d runner=%d reserve_sequence=%d release_sequence=%d receipt=%s released_at=%s\n", j.Job, j.Runner, reserve, seq, digest, at)
				return nil
			})
			if err != nil {
				return fmt.Errorf("turnover original %d: %w", i+1, err)
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(info, after) || after.Size() != info.Size() || !after.ModTime().Equal(info.ModTime()) {
		return errTurnover
	}
	if pair {
		_, err := os.Stdout.Write(report.Bytes())
		return err
	}
	fmt.Printf("historical_turnover_verified revision=%s snapshot=%s\n%s", revision, w.Snapshot, &report)
	return nil
}

func checkJob(db *sql.DB, j witnessJob, r releaseRecord, reserve, release int64, at string, completed *jobEvent) error {
	var raw []byte
	var digest, source, instance, claimed string
	var claimSeq int64
	err := db.QueryRow(`SELECT o.payload,o.payload_sha,o.stock_source,o.stock_instance,u.recorded_at,u.sequence
 FROM guarded_dir_stock_origins o JOIN audit u ON u.request_key=o.request_key
 WHERE o.request_key=? AND u.kind='dir_original_start_claim_issued'
 AND (SELECT count(*) FROM audit WHERE request_key=o.request_key AND kind=u.kind)=1`, j.Binding.RequestKey).Scan(&raw, &digest, &source, &instance, &claimed, &claimSeq)
	if err != nil || claimSeq <= reserve || claimSeq >= release || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest {
		return errTurnover
	}
	var stock admission.GuardedDirStockOrigin
	a := r.Original.PreStart.Allocation
	if json.Unmarshal(raw, &stock) != nil || stock.RequestKey != j.Binding.RequestKey || stock.AllocationSHA != a.Digest() ||
		stock.StockSource != source || stock.StockInstance != instance || stock.Runner.RunnerID != j.Runner || stock.Runner.Name != r.Original.PreStart.NativeName ||
		stock.Authority.Controller != a.Controller || stock.Authority.PoolID != a.GARMPoolID {
		return errTurnover
	}
	claimTime, e1 := time.Parse(time.RFC3339Nano, claimed)
	released, e2 := time.Parse(time.RFC3339Nano, at)
	if e1 != nil || e2 != nil || claimTime.IsZero() || stock.Runner.ObservedAt.IsZero() || stock.Runner.ObservedAt.After(claimTime) {
		return errTurnover
	}

	var first, last []byte
	if err := db.QueryRow(`SELECT a.payload,d.payload FROM guarded_dir_job_events a
 JOIN guarded_dir_job_events d ON a.request_key=d.request_key AND d.kind='completed'
 JOIN audit x ON x.request_key=a.request_key AND x.kind='dir_job_assigned'
 JOIN audit y ON y.request_key=a.request_key AND y.kind='dir_job_completed'
 WHERE x.sequence>? AND y.sequence>x.sequence AND y.sequence<?
 AND (SELECT count(*) FROM audit WHERE request_key=a.request_key AND kind IN ('dir_job_assigned','dir_job_completed','dir_job_conflict'))=2
 AND a.request_key=? AND a.kind='assigned' AND NOT EXISTS(SELECT 1 FROM guarded_dir_job_events WHERE request_key=a.request_key AND kind='conflict')`, claimSeq, release, j.Binding.RequestKey).Scan(&first, &last); err != nil {
		return errTurnover
	}
	want := cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: j.Source, RepositoryID: j.Repository, WorkflowID: j.Workflow, RunID: j.Run, Attempt: j.Attempt}, JobID: j.Job}
	var start, end jobEvent
	if json.Unmarshal(first, &start) != nil || json.Unmarshal(last, &end) != nil || start.Original != j.Binding.OriginalSHA || end.Original != start.Original || start.Job != want || end.Job != want || start.Runner != j.Runner || end.Runner != j.Runner || start.Started.Before(claimTime) || start.Observed.Before(start.Started) || !start.Completed.IsZero() || start.Conclusion != "" ||
		end.Observed.Before(start.Observed) || end.Observed.Before(end.Completed) || end.Observed.After(released) || !start.Started.Equal(end.Started) || end.Completed.Before(end.Started) || end.Conclusion != "success" {
		return errTurnover
	}
	*completed = end
	return nil
}
