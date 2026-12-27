//go:build linux

// checkrelease verifies archived guarded-directory receipts at the exact instant
// the original writer recorded release. It has no writer, host or network client.
package main

import (
	"bytes"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	_ "github.com/mattn/go-sqlite3"
)

type binding struct {
	RequestKey  string `json:"request_key"`
	OriginalSHA string `json:"original_sha256"`

	OwnerKey         string            `json:"owner_public_key"`
	StorageKey       string            `json:"custodian_public_key"`
	Checkpoint       writeranchor.Head `json:"checkpoint"`
	PolicyGeneration uint64            `json:"policy_generation"`
	PolicySHA        string            `json:"exclusion_policy_sha256"`
}

type releaseRecord struct {
	Original   nativeidentity.DirIncarnation `json:"original"`
	Delete     admission.DirDeleteRecord     `json:"delete"`
	Request    admission.Request             `json:"request"`
	Checkpoint writeranchor.Head             `json:"checkpoint"`
	ReleaseKey string                        `json:"release_key"`
	Owner      json.RawMessage               `json:"owner_receipt"`
	Storage    json.RawMessage               `json:"storage_receipt"`
}

func verify(raw []byte, b binding, digest string, releasedAt time.Time) error {
	var r releaseRecord
	if json.Unmarshal(raw, &r) != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != digest ||
		r.Request.Key == "" || r.Request.Key != b.RequestKey || !r.Original.Valid() || r.Original.Digest() != b.OriginalSHA ||
		r.Checkpoint != b.Checkpoint || b.PolicyGeneration == 0 || b.PolicySHA == "" || releasedAt.IsZero() {
		return errors.New("writer receipt, original, checkpoint or release binding mismatch")
	}
	a := r.Original.PreStart.Allocation
	if !a.Staged() || r.Request.Host != a.Host || r.Request.Pool != a.GARMPoolID || r.Request.Resources.Runners != 1 {
		return errors.New("release does not match the original staged allocation and charged request")
	}
	ownerKey, err := hex.DecodeString(b.OwnerKey)
	if err != nil {
		return errors.New("invalid enrolled owner key")
	}
	storageKey, err := hex.DecodeString(b.StorageKey)
	if err != nil {
		return errors.New("invalid enrolled custodian key")
	}
	var owner nativeidentity.DirProcessRetirementEnvelope
	if json.Unmarshal(r.Owner, &owner) != nil {
		return errors.New("missing owner receipt")
	}

	// The writer archived its joint challenge in both signed witnesses. This is
	// historical verification at the recorded decision time, never a fresh nonce.
	trust := nativeidentity.DirRetirementTrust{OwnerKey: ownerKey, CustodianKey: storageKey, Challenge: owner.Statement.Challenge,
		DeleteClaim: r.Delete.Claim, DeleteID: r.Delete.Operation, CheckpointEpoch: b.Checkpoint.Epoch, CheckpointSHA256: b.Checkpoint.CheckpointSHA256,
		PolicyGeneration: b.PolicyGeneration, ExclusionPolicySHA: b.PolicySHA}
	proof, err := nativeidentity.VerifyDirRetirement(r.Owner, r.Storage, r.Original, trust, releasedAt)
	if err != nil || !proof.Matches(r.Original, releasedAt) || proof.ReleaseKey() != r.ReleaseKey {
		return errors.New("process or storage signature, identity, policy, checkpoint or release time mismatch")
	}
	retained, err := nativeidentity.VerifyDirRetainedProcess(r.Delete.RetainedProcess, ownerKey, r.Original, r.Delete.Claim, r.Delete.Operation, releasedAt)
	if err != nil || retained.TerminalRecord() != r.Delete.ProcessRecord || owner.Statement.TerminalRecord != r.Delete.ProcessRecord ||
		!retained.CompletedAt.Equal(owner.Statement.CompletedAt) {
		return errors.New("retained process terminal mismatch")
	}
	return nil
}

func read(path string, limit int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errors.New("evidence unreadable or oversized")
	}
	return data, nil
}

// Check an independently secured standalone copy, with SQLite change detection
// disabled so inspecting it cannot create a journal or shared-memory sidecar.
func withSnapshot(path string, run func(*sql.DB) error) error {
	path, err := filepath.Abs(path)
	if err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm", "-journal"} {
		if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
			return errors.New("review requires a standalone, consistent offline SQLite copy without sidecars")
		}
	}
	u := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&immutable=1"}
	db, err := sql.Open("sqlite3", u.String())
	if err != nil {
		return err
	}
	defer db.Close()
	var app, schema int
	if db.QueryRow("PRAGMA application_id").Scan(&app) != nil || app != 0x47434331 ||
		db.QueryRow("PRAGMA user_version").Scan(&schema) != nil || schema != 33 {
		return errors.New("expected an isolated v33 controller ledger snapshot")
	}
	return run(db)
}

func review(path string, b binding) error {
	return withSnapshot(path, func(db *sql.DB) error {
		return inspect(db, b, func(_ releaseRecord, digest, at string, seq int64) error {
			fmt.Printf("historical_retirement_receipts_verified request=%s original=%s release=%s at=%s audit_sequence=%d\n", b.RequestKey, b.OriginalSHA, digest, at, seq)
			return nil
		})
	})
}

func inspect(db *sql.DB, b binding, result func(releaseRecord, string, string, int64) error) error {
	var raw []byte
	var digest, at, auditAt string
	var count, seq int64
	err := db.QueryRow(`SELECT record,absence_digest,released_at FROM releases
	    WHERE request_key=? AND length(record) BETWEEN 1 AND 16384
            AND (SELECT count(*) FROM releases WHERE request_key=?)=1`, b.RequestKey, b.RequestKey).Scan(&raw, &digest, &at)
	if err != nil {
		return errors.New("exact writer release row missing or unreadable")
	}
	err = db.QueryRow(`SELECT count(*),min(sequence),min(recorded_at) FROM audit
	    WHERE kind='released_guarded_dir_original' AND request_key=?`, b.RequestKey).Scan(&count, &seq, &auditAt)
	if err != nil || count != 1 || seq < 1 || auditAt != at {
		return errors.New("expected one matching original release audit event")
	}
	releasedAt, err := time.Parse(time.RFC3339Nano, at)
	if err != nil {
		return errors.New("invalid release time")
	}
	if err := verify(raw, b, digest, releasedAt); err != nil {
		return err
	}
	var record releaseRecord
	if err := json.Unmarshal(raw, &record); err != nil {
		return err
	}
	return result(record, digest, at, seq)
}

func check(args []string) error {
	if len(args) > 0 && args[0] == "--turnover" {
		return verifyTurnover(args[1:], false)
	}
	if len(args) == 1 && args[0] == "--pair-inventory" {
		return checkInventory(os.Stdin, os.Stdout)
	}
	if len(args) > 0 && args[0] == "--pair" {
		return verifyTurnover(args[1:], true)
	}
	if len(args) != 2 {
		return errors.New("usage: checkrelease ISOLATED-SNAPSHOT.db INDEPENDENT-BINDING.json")
	}
	raw, err := read(args[1], 4096)
	if err != nil {
		return err
	}
	var b binding
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return err
	}
	if dec.Decode(new(any)) != io.EOF {
		return errors.New("trailing binding data")
	}
	return review(args[0], b)
}

func main() {
	if err := check(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
