//go:build linux

package custodywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

const maxHistoryEntries = 10000

// ExportOwnerFixtureHistory signs only the exact physically read-only
// history of a closed fixture. It is not a native operation outcome, lease,
// installed signer, rollback anchor on its own, or a release decision.
func ExportOwnerFixtureHistory(ctx context.Context, path string, pins historyattestation.Pins, key ed25519.PrivateKey) (historyattestation.Signed, error) {
	if ctx == nil || ctx.Err() != nil || pins.Challenge == ([32]byte{}) ||
		pins.Scope == ([32]byte{}) || pins.Lineage == ([32]byte{}) || len(key) != ed25519.PrivateKeySize {
		return historyattestation.Signed{}, ErrWitness
	}
	var head historyattestation.Head
	err := ReadClosedFixture(ctx, path, func(tx *sql.Tx) error {
		var err error
		head, err = ownerFixtureHistory(ctx, tx, hex.EncodeToString(pins.Scope[:]), hex.EncodeToString(pins.Lineage[:]))
		return err
	})
	if err != nil || ctx.Err() != nil {
		return historyattestation.Signed{}, ErrWitness
	}
	return historyattestation.Sign(historyattestation.Owner, pins, head, key)
}

func validOwnerDigest(v string) bool {
	if len(v) != 64 {
		return false
	}
	raw, err := hex.DecodeString(v)
	return err == nil && hex.EncodeToString(raw) == v && [32]byte(raw) != ([32]byte{})
}

func ownerFixtureHistory(ctx context.Context, tx *sql.Tx, scope, lineage string) (historyattestation.Head, error) {
	var app, schema, queryOnly, epoch int
	var gotScope, gotLineage string
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly) != nil || queryOnly != 1 ||
		tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != 0x494f574a ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&schema) != nil || schema != 2 ||
		tx.QueryRowContext(ctx, "SELECT lineage,scope,epoch FROM owner_epoch WHERE id=1").Scan(&gotLineage, &gotScope, &epoch) != nil ||
		gotLineage != lineage || gotScope != scope || (epoch != 1 && epoch != 2) {
		return historyattestation.Head{}, ErrWitness
	}
	var orphan bool
	if tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM terminal_witness w
LEFT JOIN accepted_intent a ON a.request=w.request WHERE a.request IS NULL)`).Scan(&orphan) != nil || orphan {
		return historyattestation.Head{}, ErrWitness
	}
	hasher := sha256.New()
	appendFields := func(fields ...string) {
		for _, field := range fields {
			io.WriteString(hasher, field)
			io.WriteString(hasher, "\x00")
		}
	}
	out := historyattestation.Head{Generation: uint64(epoch)}
	appendFields("guarded-native-owner-history/v1", "owner-journal-schema-2", lineage, scope)
	if epoch == 2 {
		appendFields("stopped")
	} else {
		appendFields("accepting")
	}
	rows, err := tx.QueryContext(ctx, `SELECT a.request,a.digest,a.epoch,a.dispatch_claimed,w.evidence
FROM accepted_intent a LEFT JOIN terminal_witness w ON w.request=a.request ORDER BY a.request LIMIT ?`, maxHistoryEntries+1)
	if err != nil {
		return historyattestation.Head{}, ErrWitness
	}
	defer rows.Close()
	entries, claims := 0, 0
	for rows.Next() {
		entries++
		var request, payload string
		var acceptedEpoch, claimed int
		var evidence sql.NullString
		if rows.Scan(&request, &payload, &acceptedEpoch, &claimed, &evidence) != nil || entries > maxHistoryEntries ||
			!validOwnerDigest(request) || !validOwnerDigest(payload) || acceptedEpoch != 1 || (claimed != 0 && claimed != 1) ||
			(evidence.Valid && (claimed != 1 || !validOwnerDigest(evidence.String))) {
			return historyattestation.Head{}, ErrWitness
		}
		state := "accepted"
		out.Generation++
		if claimed == 1 {
			claims++
			out.Generation++
			state = "claimed_unresolved"
		}
		if claims > 1 {
			return historyattestation.Head{}, ErrWitness
		}
		if evidence.Valid {
			out.Generation++
			state = "terminal_evidence_retained_not_settled"
		}
		appendFields("intent-epoch-1", request, payload, state, evidence.String)
	}
	if rows.Err() != nil || rows.Close() != nil || ctx.Err() != nil {
		return historyattestation.Head{}, ErrWitness
	}
	copy(out.Digest[:], hasher.Sum(nil))
	return out, nil
}
