//go:build linux

package incusownerjournal

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"io"
	"net/url"
	"os"
	"syscall"
)

const maxHistoryEntries = 10000

// HistoryObservation is local diagnostic evidence only. Its head is neither
// authenticated off-host nor authoritative against restoration of old bytes.
// A separate custodian must compare authenticated current controller/owner
// heads; only their installed trust topology can make that comparison useful.
type HistoryObservation struct {
	SchemaVersion int
	Generation    uint64
	Digest        [32]byte
	Stopped       bool
	Reviewed      string
}

// ObserveHistory hashes committed history in one physically read-only
// snapshot. Scope and lineage are independent required pins; review, when
// present, must match the exact durable request, payload and acceptance epoch.
// No write opener, credential, schema change or outcome settlement is used.
func ObserveHistory(ctx context.Context, path, scope, lineage string, review *Intent) (HistoryObservation, error) {
	if ctx == nil || !validDigest(scope) || !validDigest(lineage) || (review != nil && !validIntent(*review)) {
		return HistoryObservation{}, ErrJournal
	}
	path, err := privatePath(path)
	if err != nil {
		return HistoryObservation{}, err
	}
	initial, err := os.Lstat(path)
	if err != nil || !initial.Mode().IsRegular() || !private(initial) || initial.Sys().(*syscall.Stat_t).Nlink != 1 {
		return HistoryObservation{}, ErrJournal
	}
	dsn := url.URL{Scheme: "file", Path: path, RawQuery: "mode=ro&_busy_timeout=2000&_foreign_keys=on&_query_only=true&_txlock=deferred"}
	db, err := sql.Open("sqlite3", dsn.String())
	if err != nil {
		return HistoryObservation{}, ErrJournal
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return HistoryObservation{}, errors.Join(ErrJournal, ctx.Err())
	}
	defer tx.Rollback()

	var app, schema, queryOnly, epoch int
	var gotScope, gotLineage string
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly) != nil || queryOnly != 1 ||
		tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != applicationID ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil || schema != 2 ||
		tx.QueryRowContext(ctx, "SELECT lineage,scope,epoch FROM owner_epoch WHERE id=1").Scan(&gotLineage, &gotScope, &epoch) != nil ||
		gotLineage != lineage || gotScope != scope || (epoch != 1 && epoch != 2) {
		return HistoryObservation{}, errors.Join(ErrJournal, ctx.Err())
	}
	var orphan bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM terminal_witness w
LEFT JOIN accepted_intent a ON a.request=w.request WHERE a.request IS NULL)`).Scan(&orphan) != nil || orphan {
		return HistoryObservation{}, ErrJournal
	}
	hasher := sha256.New()
	appendFields := func(fields ...string) {
		for _, field := range fields {
			io.WriteString(hasher, field)
			io.WriteString(hasher, "\x00")
		}
	}
	out := HistoryObservation{SchemaVersion: schema, Generation: uint64(epoch), Stopped: epoch == 2}
	appendFields("guarded-native-owner-history/v1", "owner-journal-schema-2", lineage, scope)
	if out.Stopped {
		appendFields("stopped")
	} else {
		appendFields("accepting")
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.request,a.digest,a.epoch,a.dispatch_claimed,w.evidence
FROM accepted_intent a LEFT JOIN terminal_witness w ON w.request=a.request ORDER BY a.request LIMIT ?`, maxHistoryEntries+1)
	if err != nil {
		return HistoryObservation{}, errors.Join(ErrJournal, ctx.Err())
	}
	defer rows.Close()
	entries, claims := 0, 0
	for rows.Next() {
		entries++
		var request, payload string
		var acceptedEpoch, claimed int
		var evidence sql.NullString
		if rows.Scan(&request, &payload, &acceptedEpoch, &claimed, &evidence) != nil || entries > maxHistoryEntries ||
			!validDigest(request) || !validDigest(payload) || acceptedEpoch != 1 || (claimed != 0 && claimed != 1) ||
			(evidence.Valid && (claimed != 1 || !validDigest(evidence.String))) {
			return HistoryObservation{}, ErrJournal
		}
		state := "accepted"
		out.Generation++
		if claimed == 1 {
			claims++
			out.Generation++
			state = "claimed_unresolved"
		}
		if claims > 1 {
			return HistoryObservation{}, ErrJournal
		}
		if evidence.Valid {
			out.Generation++
			state = "terminal_evidence_retained_not_settled"
		}
		appendFields("intent-epoch-1", request, payload, state, evidence.String)
		if review != nil && request == review.Request {
			if payload != review.PayloadDigest || int64(acceptedEpoch) != review.Epoch {
				return HistoryObservation{}, ErrDenied
			}
			out.Reviewed = state
		}
	}
	if rows.Err() != nil || rows.Close() != nil || tx.Rollback() != nil || ctx.Err() != nil {
		return HistoryObservation{}, errors.Join(ErrJournal, ctx.Err())
	}
	if review != nil && out.Reviewed == "" {
		return HistoryObservation{}, ErrDenied
	}
	after, err := os.Lstat(path)
	if err != nil || !os.SameFile(initial, after) || !private(after) || after.Sys().(*syscall.Stat_t).Nlink != 1 {
		return HistoryObservation{}, ErrJournal
	}
	copy(out.Digest[:], hasher.Sum(nil))
	return out, nil
}
