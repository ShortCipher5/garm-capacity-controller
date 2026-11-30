package demandrepair

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	_ "github.com/mattn/go-sqlite3"
)

const (
	ciMetadataApplicationID = 0x47434d52 // GCMR
	ciMetadataJobLimit      = 100_000
	ciMetadataLiveLimit     = 20_000
	ciMetadataReplayLimit   = 20_000
	ciMetadataMaxPayload    = 2048
	ciMetadataRetention     = 30 * 24 * time.Hour
)

const ciMetadataReceiptSchema = `
CREATE TABLE identity (id INTEGER PRIMARY KEY CHECK(id=1), lineage TEXT NOT NULL, clock INTEGER NOT NULL CHECK(clock>=0)) STRICT;
CREATE TABLE jobs (
 id INTEGER PRIMARY KEY,
 repository INTEGER NOT NULL CHECK(repository>0),
 run INTEGER NOT NULL CHECK(run>0),
 attempt INTEGER NOT NULL CHECK(attempt>0),
 job INTEGER NOT NULL CHECK(job>0),
 check_run INTEGER NOT NULL CHECK(check_run>0),
 digest BLOB NOT NULL CHECK(length(digest)=32),
 UNIQUE(repository,run,attempt,job),
 UNIQUE(repository,check_run)
) STRICT;
CREATE TABLE metadata (
 id INTEGER PRIMARY KEY REFERENCES jobs(id),
 payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 2048),
 accepted INTEGER NOT NULL CHECK(accepted>0),
 retain_until INTEGER NOT NULL CHECK(retain_until>accepted)
) STRICT;
CREATE INDEX metadata_retention ON metadata(retain_until);
CREATE TABLE replays (
 replay BLOB PRIMARY KEY NOT NULL CHECK(length(replay)=32),
 id INTEGER NOT NULL REFERENCES jobs(id),
 expires INTEGER NOT NULL CHECK(expires>0)
) STRICT;
CREATE INDEX replay_expiry ON replays(expires);
CREATE TRIGGER immutable_job_update BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT,'immutable metadata identity'); END;
CREATE TRIGGER immutable_job_delete BEFORE DELETE ON jobs BEGIN SELECT RAISE(ABORT,'immutable metadata identity'); END;
CREATE TRIGGER immutable_metadata_update BEFORE UPDATE ON metadata BEGIN SELECT RAISE(ABORT,'immutable metadata receipt'); END;
CREATE TRIGGER immutable_replay_update BEFORE UPDATE ON replays BEGIN SELECT RAISE(ABORT,'immutable replay receipt'); END;
CREATE TRIGGER immutable_lineage_update BEFORE UPDATE OF lineage ON identity BEGIN SELECT RAISE(ABORT,'immutable lineage'); END;
CREATE TRIGGER immutable_lineage_delete BEFORE DELETE ON identity BEGIN SELECT RAISE(ABORT,'immutable lineage'); END;
PRAGMA application_id=1195593042;
PRAGMA user_version=1;
`

type ciWorkflowReceiptFile struct {
	RepositoryID int64
	Locator      ciWorkflowLocator
	Digest       [sha256.Size]byte
}

type ciJobMetadataReceipt struct {
	Job               cihealth.JobKey
	CheckRunID        int64
	Caller            ciWorkflowReceiptFile
	Reusable          *ciWorkflowReceiptFile
	EnrollmentBinding string
}

type ciReceiptFileWire struct {
	RepositoryID                     int64
	Repository, Path, Commit, SHA256 string
}

type ciReceiptWire struct {
	Job               cihealth.JobKey
	CheckRunID        int64
	Caller            ciReceiptFileWire
	Reusable          *ciReceiptFileWire `json:",omitempty"`
	EnrollmentBinding string             `json:",omitempty"`
}

func ciReceiptDigest(s string) bool {
	b, err := hex.DecodeString(s)
	return len(s) == sha256.Size*2 && err == nil && hex.EncodeToString(b) == s && s != strings.Repeat("0", sha256.Size*2)
}

func ciReceiptFile(file ciWorkflowReceiptFile) (ciReceiptFileWire, bool) {
	r := file.Locator.repository
	owner, name, ok := strings.Cut(r, "/")
	if !ok || !segment.MatchString(owner) || !segment.MatchString(name) || file.RepositoryID <= 0 || file.Digest == [sha256.Size]byte{} ||
		!ciValidReference(CIReferencedWorkflow{Path: r + "/" + file.Locator.path + "@" + file.Locator.commit, SHA: file.Locator.commit}) {
		return ciReceiptFileWire{}, false
	}
	return ciReceiptFileWire{file.RepositoryID, strings.ToLower(r), file.Locator.path, file.Locator.commit, hex.EncodeToString(file.Digest[:])}, true
}

func ciReceiptAsFile(w ciReceiptFileWire) ciWorkflowReceiptFile {
	var digest [sha256.Size]byte
	if ciReceiptDigest(w.SHA256) {
		b, _ := hex.DecodeString(w.SHA256)
		copy(digest[:], b)
	}
	return ciWorkflowReceiptFile{w.RepositoryID, ciWorkflowLocator{w.Repository, w.Path, w.Commit}, digest}
}

func ciEncodeReceipt(receipt ciJobMetadataReceipt) ([]byte, bool) {
	a := receipt.Job.Attempt
	caller, ok := ciReceiptFile(receipt.Caller)
	if !ok || !ciReceiptDigest(a.Source) || a.RepositoryID <= 0 || a.WorkflowID <= 0 || a.RunID <= 0 || a.Attempt <= 0 ||
		receipt.Job.JobID <= 0 || receipt.CheckRunID <= 0 || caller.RepositoryID != a.RepositoryID ||
		receipt.EnrollmentBinding != "" && !ciReceiptDigest(receipt.EnrollmentBinding) {
		return nil, false
	}
	data := ciReceiptWire{Job: receipt.Job, CheckRunID: receipt.CheckRunID, Caller: caller, EnrollmentBinding: receipt.EnrollmentBinding}
	if receipt.Reusable != nil {
		f, ok := ciReceiptFile(*receipt.Reusable)
		if !ok || (caller.Repository == f.Repository) != (caller.RepositoryID == f.RepositoryID) {
			return nil, false
		}
		data.Reusable = &f
	}
	b, err := json.Marshal(data)
	return b, err == nil && len(b) <= ciMetadataMaxPayload
}

func ciDecodeReceipt(payload []byte) (ciJobMetadataReceipt, bool) {
	var w ciReceiptWire
	if len(payload) < 1 || len(payload) > ciMetadataMaxPayload || json.Unmarshal(payload, &w) != nil {
		return ciJobMetadataReceipt{}, false
	}
	out := ciJobMetadataReceipt{Job: w.Job, CheckRunID: w.CheckRunID, Caller: ciReceiptAsFile(w.Caller), EnrollmentBinding: w.EnrollmentBinding}
	if w.Reusable != nil {
		f := ciReceiptAsFile(*w.Reusable)
		out.Reusable = &f
	}
	b, ok := ciEncodeReceipt(out)
	return out, ok && bytes.Equal(payload, b)
}

// This store is inert until explicitly provisioned by a trusted operator. Its
// mode-0700 directory and mode-0600 files are not accessible to workflow jobs.
// The retained payload is not allocation, sample, job-key or sizing authority.
type ciMetadataReceiptStore struct {
	db      *sql.DB
	lineage string
}

func ciMetadataPath(path string) (string, error) {
	if path == "" {
		return "", ErrObservation
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", ErrObservation
	}
	d, err := os.Lstat(filepath.Dir(abs))
	if err != nil || !d.IsDir() || d.Mode().Perm() != 0700 {
		return "", ErrObservation
	}
	if sys, ok := d.Sys().(*syscall.Stat_t); !ok || sys.Uid != uint32(os.Geteuid()) {
		return "", ErrObservation
	}
	return abs, nil
}

func ciCheckMetadataFile(path string) bool {
	f, err := privateFile(path, syscall.O_RDONLY|syscall.O_NONBLOCK)
	return err == nil && f.Close() == nil
}

// initializeCIMetadataReceiptStore never adopts/replaces existing state. Keep
// its returned lineage independently; restart must use Open and fail if state
// is missing. Like other local owner-private ledgers, this cannot detect a
// trusted owner restoring an older same-lineage raw database: do not do that.
func initializeCIMetadataReceiptStore(ctx context.Context, path string) (*ciMetadataReceiptStore, error) {
	abs, err := ciMetadataPath(path)
	if err != nil || ctx == nil || ctx.Err() != nil {
		return nil, ErrObservation
	}
	for _, suffix := range []string{"-journal", "-wal", "-shm"} {
		if _, err := os.Lstat(abs + suffix); !errors.Is(err, os.ErrNotExist) {
			return nil, ErrObservation
		}
	}
	var entropy [sha256.Size]byte
	if _, err := rand.Read(entropy[:]); err != nil {
		return nil, ErrObservation
	}
	f, err := privateFile(abs, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL)
	if err != nil || f.Close() != nil {
		return nil, ErrObservation
	}
	store, err := ciOpenMetadataStore(ctx, abs, hex.EncodeToString(entropy[:]), true)
	if err != nil {
		return nil, ErrObservation
	}
	d, err := os.Open(filepath.Dir(abs))
	if err != nil {
		store.db.Close()
		return nil, ErrObservation
	}
	syncErr, closeErr := d.Sync(), d.Close()
	if syncErr != nil || closeErr != nil {
		store.db.Close()
		return nil, ErrObservation
	}
	return store, nil
}

func openCIMetadataReceiptStore(ctx context.Context, path, lineage string) (*ciMetadataReceiptStore, error) {
	abs, err := ciMetadataPath(path)
	if err != nil {
		return nil, ErrObservation
	}
	return ciOpenMetadataStore(ctx, abs, lineage, false)
}

func ciOpenMetadataStore(ctx context.Context, abs, lineage string, initialize bool) (*ciMetadataReceiptStore, error) {
	if ctx == nil || ctx.Err() != nil || !ciReceiptDigest(lineage) || !ciCheckMetadataFile(abs) {
		return nil, ErrObservation
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		// A database from a different journal mode is not this ledger.
		if _, err := os.Lstat(abs + suffix); !errors.Is(err, os.ErrNotExist) {
			return nil, ErrObservation
		}
	}
	if _, err := os.Lstat(abs + "-journal"); !errors.Is(err, os.ErrNotExist) && !ciCheckMetadataFile(abs+"-journal") {
		return nil, ErrObservation
	}
	loc := url.URL{Scheme: "file", Path: abs, RawQuery: "mode=rw&_busy_timeout=1500&_synchronous=FULL&_foreign_keys=on&_txlock=immediate"}
	db, err := sql.Open("sqlite3", loc.String())
	if err != nil {
		return nil, ErrObservation
	}
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	check := func() error {
		if _, err := db.ExecContext(ctx, "PRAGMA trusted_schema=OFF"); err != nil {
			return err
		}
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		defer tx.Rollback()
		var app, version, sync, foreign, trust int
		var mode string
		for stmt, dst := range map[string]any{"PRAGMA application_id": &app, "PRAGMA user_version": &version, "PRAGMA journal_mode": &mode,
			"PRAGMA synchronous": &sync, "PRAGMA foreign_keys": &foreign, "PRAGMA trusted_schema": &trust} {
			if err := tx.QueryRowContext(ctx, stmt).Scan(dst); err != nil {
				return err
			}
		}
		if mode != "delete" || sync != 2 || foreign != 1 || trust != 0 {
			return ErrObservation
		}
		if initialize {
			var existing int
			if app != 0 || version != 0 || tx.QueryRowContext(ctx, "SELECT count(*) FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").Scan(&existing) != nil || existing != 0 {
				return ErrObservation
			}
			if _, err := tx.ExecContext(ctx, ciMetadataReceiptSchema); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO identity(id,lineage,clock) VALUES(1,?,0)", lineage); err != nil {
				return err
			}
		} else {
			var actual string
			if app != ciMetadataApplicationID || version != 1 || tx.QueryRowContext(ctx, "SELECT lineage FROM identity WHERE id=1").Scan(&actual) != nil || actual != lineage ||
				!ciMetadataSchemaCurrent(ctx, tx) {
				return ErrObservation
			}
		}
		return tx.Commit()
	}
	if check() != nil {
		db.Close()
		return nil, ErrObservation
	}
	return &ciMetadataReceiptStore{db, lineage}, nil
}

func (s *ciMetadataReceiptStore) close() error { return s.db.Close() }

func ciSameReceiptLocator(a, b ciWorkflowLocator) bool {
	return strings.EqualFold(a.repository, b.repository) && a.path == b.path && a.commit == b.commit
}

func ciReceiptsTime(t time.Time) bool { return t.Unix() > 0 && t.Year() < 2100 }

// A successful final guard returns a release function. Keep that guard held
// until the transaction has committed, including on an idempotent retry.
type ciMetadataFinalGuard func() (release func(), err error)

func (s *ciMetadataReceiptStore) transaction(ctx context.Context, now time.Time, fn func(*sql.Tx) error, final ciMetadataFinalGuard) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || !ciReceiptsTime(now) {
		return ErrObservation
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return ErrObservation
	}
	defer tx.Rollback()
	var floor int64
	if tx.QueryRowContext(ctx, "SELECT clock FROM identity WHERE id=1 AND lineage=?", s.lineage).Scan(&floor) != nil || now.UnixNano() < floor {
		return ErrObservation
	}
	if err := fn(tx); err != nil {
		return ErrObservation
	}
	if _, err := tx.ExecContext(ctx, "UPDATE identity SET clock=? WHERE id=1", now.UnixNano()); err != nil {
		return ErrObservation
	}
	if final != nil {
		release, err := final()
		if err != nil || release == nil {
			return ErrObservation
		}
		defer release()
	}
	if ctx.Err() != nil || tx.Commit() != nil {
		return ErrObservation
	}
	return nil
}

func ciPruneMetadata(ctx context.Context, tx *sql.Tx, now int64) error {
	for _, stmt := range []string{"DELETE FROM replays WHERE expires<=?", "DELETE FROM metadata WHERE retain_until<=?"} {
		if _, err := tx.ExecContext(ctx, stmt, now); err != nil {
			return err
		}
	}
	return nil
}

func (s *ciMetadataReceiptStore) prune(ctx context.Context, now time.Time) error {
	return s.transaction(ctx, now, func(tx *sql.Tx) error { return ciPruneMetadata(ctx, tx, now.UnixNano()) }, nil)
}

func ciMetadataHasRoom(ctx context.Context, tx *sql.Tx, query string, limit int) bool {
	var ignored int
	return errors.Is(tx.QueryRowContext(ctx, query, limit-1).Scan(&ignored), sql.ErrNoRows)
}

// commit is called only after the freshly joined GitHub attempt and Contents
// reader prove the exact source, numeric job, and both content digests. This
// boundary independently enforces correspondence to the authenticated claims.
// An exact retry returns (false,nil); nothing else can replace a committed job.
// Capacity exhaustion refuses rather than evicting a live replay or job guard.
func (s *ciMetadataReceiptStore) commit(ctx context.Context, now time.Time, v ciVerifiedOIDC, receipt ciJobMetadataReceipt, final ciMetadataFinalGuard) (bool, error) {
	if final == nil {
		return false, ErrObservation
	}
	raw, ok := ciEncodeReceipt(receipt)
	c, a := v.claims, receipt.Job.Attempt
	if !ok || v.replayKey == [sha256.Size]byte{} || !ciReceiptsTime(now) || !ciReceiptsTime(v.expires) || !now.Before(v.expires) ||
		v.expires.Sub(now) > 15*time.Minute || a.RepositoryID != c.repositoryID || a.RunID != c.runID || a.Attempt != c.attempt || receipt.CheckRunID != c.checkRunID {
		return false, ErrObservation
	}
	caller, _, ok := ciParseWorkflowLocator(c.workflowRef, c.workflowSHA)
	if !ok || !ciSameReceiptLocator(caller, receipt.Caller.Locator) {
		return false, ErrObservation
	}
	if c.jobWorkflowRef != "" || c.jobWorkflowSHA != "" {
		reusable, _, ok := ciParseWorkflowLocator(c.jobWorkflowRef, c.jobWorkflowSHA)
		if !ok || receipt.Reusable == nil || !ciSameReceiptLocator(reusable, receipt.Reusable.Locator) {
			return false, ErrObservation
		}
	} else if receipt.Reusable != nil {
		return false, ErrObservation
	}
	digest := sha256.Sum256(raw)
	inserted := false
	err := s.transaction(ctx, now, func(tx *sql.Tx) error {
		if err := ciPruneMetadata(ctx, tx, now.UnixNano()); err != nil {
			return err
		}
		var existing, stored []byte
		var expiry int64
		err := tx.QueryRowContext(ctx, `SELECT j.digest,r.expires,m.payload FROM replays r JOIN jobs j USING(id)
   LEFT JOIN metadata m USING(id) WHERE r.replay=?`, v.replayKey[:]).Scan(&existing, &expiry, &stored)
		if err == nil {
			if expiry != v.expires.UnixNano() || !bytes.Equal(existing, digest[:]) || !bytes.Equal(stored, raw) {
				return ErrObservation
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if !ciMetadataHasRoom(ctx, tx, "SELECT 1 FROM jobs LIMIT 1 OFFSET ?", ciMetadataJobLimit) ||
			!ciMetadataHasRoom(ctx, tx, "SELECT 1 FROM metadata LIMIT 1 OFFSET ?", ciMetadataLiveLimit) ||
			!ciMetadataHasRoom(ctx, tx, "SELECT 1 FROM replays LIMIT 1 OFFSET ?", ciMetadataReplayLimit) {
			return ErrObservation
		}
		result, err := tx.ExecContext(ctx, "INSERT INTO jobs(repository,run,attempt,job,check_run,digest) VALUES(?,?,?,?,?,?)",
			a.RepositoryID, a.RunID, a.Attempt, receipt.Job.JobID, receipt.CheckRunID, digest[:])
		if err != nil {
			return err
		}
		id, err := result.LastInsertId()
		if err != nil || id <= 0 {
			return ErrObservation
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO metadata(id,payload,accepted,retain_until) VALUES(?,?,?,?)",
			id, raw, now.UnixNano(), now.Add(ciMetadataRetention).UnixNano()); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO replays(replay,id,expires) VALUES(?,?,?)", v.replayKey[:], id, v.expires.UnixNano()); err != nil {
			return err
		}
		inserted = true
		return nil
	}, final)
	return inserted && err == nil, err
}

func (s *ciMetadataReceiptStore) lookup(ctx context.Context, now time.Time, job cihealth.JobKey) (ciJobMetadataReceipt, error) {
	receipt, _, err := s.lookupRetained(ctx, now, job)
	return receipt, err
}

func (s *ciMetadataReceiptStore) lookupRetained(ctx context.Context, now time.Time, job cihealth.JobKey) (ciJobMetadataReceipt, time.Time, error) {
	var receipt ciJobMetadataReceipt
	var until time.Time
	err := s.transaction(ctx, now, func(tx *sql.Tx) error {
		var digest, raw []byte
		var check, accepted, retained int64
		a := job.Attempt
		if tx.QueryRowContext(ctx, `SELECT j.digest,j.check_run,m.payload,m.accepted,m.retain_until FROM jobs j JOIN metadata m USING(id)
   WHERE j.repository=? AND j.run=? AND j.attempt=? AND j.job=?`, a.RepositoryID, a.RunID, a.Attempt, job.JobID).Scan(&digest, &check, &raw, &accepted, &retained) != nil ||
			now.UnixNano() < accepted || now.UnixNano() >= retained || retained-accepted != int64(ciMetadataRetention) {
			return ErrObservation
		}
		sum := sha256.Sum256(raw)
		if !bytes.Equal(digest, sum[:]) {
			return ErrObservation
		}
		read, ok := ciDecodeReceipt(raw)
		if !ok || read.Job != job || read.CheckRunID != check {
			return ErrObservation
		}
		receipt, until = read, time.Unix(0, retained).UTC()
		return nil
	}, nil)
	if err != nil {
		return ciJobMetadataReceipt{}, time.Time{}, err
	}
	return receipt, until, nil
}
