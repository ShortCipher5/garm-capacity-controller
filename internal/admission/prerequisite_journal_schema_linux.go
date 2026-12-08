//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"fmt"
	"strings"
)

const prerequisiteJournalSchemaVersion = 1

type prerequisiteSchemaObject struct{ kind, name, ddl string }

// Unlike generic legacy parsing, these dedicated tables/triggers are checked
// against their exact declared definition. Merely naming a table does not
// grant the feature or allow startup to adopt a partial installation.
var prerequisiteSchemaObjects = []prerequisiteSchemaObject{
	{"table", "onboarding_prerequisite_attempts", `CREATE TABLE onboarding_prerequisite_attempts (
 seq INTEGER PRIMARY KEY AUTOINCREMENT,
 id TEXT NOT NULL UNIQUE CHECK(length(id)=64),
 target_id TEXT NOT NULL CHECK(length(target_id) BETWEEN 1 AND 64),
 target_binding TEXT NOT NULL CHECK(length(target_binding)=64),
 approval_sha256 TEXT NOT NULL UNIQUE CHECK(length(approval_sha256)=64),
 approval BLOB NOT NULL CHECK(length(approval) BETWEEN 2 AND 1048576),
 created_at TEXT NOT NULL
) STRICT`},
	{"table", "onboarding_prerequisite_results", `CREATE TABLE onboarding_prerequisite_results (
 attempt_id TEXT PRIMARY KEY NOT NULL REFERENCES onboarding_prerequisite_attempts(id),
 status TEXT NOT NULL CHECK(status IN ('verified-applied','verified-no-effect')),
 result_sha256 TEXT NOT NULL CHECK(length(result_sha256)=64),
 result BLOB NOT NULL CHECK(length(result) BETWEEN 2 AND 1048576),
 resolved_at TEXT NOT NULL
) STRICT`},
	{"index", "onboarding_prerequisite_target", `CREATE INDEX onboarding_prerequisite_target ON onboarding_prerequisite_attempts(target_id,target_binding,seq)`},
	{"index", "onboarding_prerequisite_binding", `CREATE INDEX onboarding_prerequisite_binding ON onboarding_prerequisite_attempts(target_binding)`},
	{"trigger", "onboarding_prerequisite_only_one_possible_effect", `CREATE TRIGGER onboarding_prerequisite_only_one_possible_effect BEFORE INSERT ON onboarding_prerequisite_attempts
WHEN EXISTS(
 SELECT 1 FROM onboarding_prerequisite_attempts a LEFT JOIN onboarding_prerequisite_results r ON r.attempt_id=a.id
 WHERE r.attempt_id IS NULL AND (a.target_id=NEW.target_id OR a.target_binding=NEW.target_binding))
BEGIN SELECT RAISE(ABORT,'prerequisite attempt remains unresolved'); END`},
	{"trigger", "onboarding_prerequisite_no_attempt_edits", `CREATE TRIGGER onboarding_prerequisite_no_attempt_edits BEFORE UPDATE ON onboarding_prerequisite_attempts
BEGIN SELECT RAISE(ABORT,'prerequisite attempt immutable'); END`},
	{"trigger", "onboarding_prerequisite_no_attempt_delete", `CREATE TRIGGER onboarding_prerequisite_no_attempt_delete BEFORE DELETE ON onboarding_prerequisite_attempts
BEGIN SELECT RAISE(ABORT,'prerequisite attempt permanent'); END`},
	{"trigger", "onboarding_prerequisite_no_result_edits", `CREATE TRIGGER onboarding_prerequisite_no_result_edits BEFORE UPDATE ON onboarding_prerequisite_results
BEGIN SELECT RAISE(ABORT,'prerequisite result immutable'); END`},
	{"trigger", "onboarding_prerequisite_no_result_delete", `CREATE TRIGGER onboarding_prerequisite_no_result_delete BEFORE DELETE ON onboarding_prerequisite_results
BEGIN SELECT RAISE(ABORT,'prerequisite result permanent'); END`},
	{"table", "onboarding_prerequisite_schema", `CREATE TABLE onboarding_prerequisite_schema (
 id INTEGER PRIMARY KEY CHECK(id=1),
 version INTEGER NOT NULL CHECK(version>0),
 sha256 TEXT NOT NULL CHECK(length(sha256)=64)
) STRICT`},
}

func prerequisiteJournalDigest() string {
	var ddl strings.Builder
	for _, o := range prerequisiteSchemaObjects {
		fmt.Fprintf(&ddl, "%s\x00%s\x00%s\x00", o.kind, o.name, o.ddl)
	}
	d := sha256.Sum256([]byte(ddl.String()))
	return hex.EncodeToString(d[:])
}

func prerequisiteJournalState(ctx context.Context, tx *sql.Tx) (bool, error) {
	found := 0
	for _, object := range prerequisiteSchemaObjects {
		var kind, ddl string
		err := tx.QueryRowContext(ctx, "SELECT type,sql FROM sqlite_master WHERE name=?", object.name).Scan(&kind, &ddl)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return false, err
		}
		if kind != object.kind || ddl != object.ddl {
			return false, ErrPrerequisiteConflict
		}
		found++
	}
	if found == 0 {
		return false, nil
	}
	if found != len(prerequisiteSchemaObjects) {
		return false, ErrPrerequisiteConflict
	}
	var version int
	var digest string
	if err := tx.QueryRowContext(ctx, "SELECT version,sha256 FROM onboarding_prerequisite_schema WHERE id=1").Scan(&version, &digest); err != nil ||
		version != prerequisiteJournalSchemaVersion || digest != prerequisiteJournalDigest() {
		return false, ErrPrerequisiteConflict
	}
	return true, nil
}

func requirePrerequisiteJournal(ctx context.Context, tx *sql.Tx) error {
	ready, err := prerequisiteJournalState(ctx, tx)
	if err != nil {
		return err
	}
	if !ready {
		return ErrPrerequisiteJournalUnavailable
	}
	return nil
}

func (s *SQLiteStore) canUsePrerequisiteJournal(ctx context.Context) bool {
	return s != nil && ctx != nil && ctx.Err() == nil && !s.ActiveTier1WriterBound()
}

// InitializePrerequisiteJournal is an explicit feature-owned migration for
// ordinary admin storage, not a generic startup step. It changes neither the
// ledger user_version nor the incus setup journal.
func (s *SQLiteStore) InitializePrerequisiteJournal(ctx context.Context) error {
	if !s.canUsePrerequisiteJournal(ctx) {
		return ErrDenied
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		installed, err := prerequisiteJournalState(ctx, tx)
		if err != nil || installed {
			return err
		}
		for _, object := range prerequisiteSchemaObjects {
			if _, err := tx.ExecContext(ctx, object.ddl); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, "INSERT INTO onboarding_prerequisite_schema(id,version,sha256) VALUES(1,?,?)", prerequisiteJournalSchemaVersion, prerequisiteJournalDigest())
		return err
	})
}

// PrerequisiteJournalInstalled distinguishes a pristine optional feature
// from an invalid or partial installation, using a physical read-only tx.
func (s *SQLiteStore) PrerequisiteJournalInstalled(ctx context.Context) (bool, error) {
	if !s.canUsePrerequisiteJournal(ctx) {
		return false, ErrDenied
	}
	var installed bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		installed, err = prerequisiteJournalState(ctx, tx)
		return err
	})
	return installed, err
}
