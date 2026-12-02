//go:build linux

package admission

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"hash"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/qualification/custodywitness"
)

const guardedHistoryMaxRows = 250000

// ExportGuardedControllerFixtureHistoryForTest signs a closed, quiescent
// disposable ledger. It is compiled only into tests. It never opens a ledger
// writer or consults a caller-supplied history head.
func ExportGuardedControllerFixtureHistoryForTest(ctx context.Context, path, identityPath, domainID string, pins historyattestation.Pins, key ed25519.PrivateKey) (historyattestation.Signed, error) {
	return exportGuardedFixtureHistory(ctx, path, identityPath, domainID, "active", pins, key)
}

// ExportGuardedOfflineGrantHistoryForTest measures the exact backing used by
// the test-only stock-grant fixture. It cannot authenticate an active runtime,
// archive, or restored artifact with the offline fixture pin.
func ExportGuardedOfflineGrantHistoryForTest(ctx context.Context, path, identityPath, domainID string, pins historyattestation.Pins, key ed25519.PrivateKey) (historyattestation.Signed, error) {
	return exportGuardedFixtureHistory(ctx, path, identityPath, domainID, "offline", pins, key)
}

func exportGuardedFixtureHistory(ctx context.Context, path, identityPath, domainID, expectedKind string, pins historyattestation.Pins, key ed25519.PrivateKey) (historyattestation.Signed, error) {
	if ctx == nil || ctx.Err() != nil || !bindingFingerprint(domainID) ||
		pins.Challenge == ([32]byte{}) || pins.Scope == ([32]byte{}) || len(key) != ed25519.PrivateKeySize {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	if _, err := sqliteRuntimePrivatePath(identityPath, true); err != nil {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	identity, err := securefiles.Read(identityPath, 65)
	if err != nil {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	lineage := strings.TrimSuffix(string(identity), "\n")
	if !bindingFingerprint(lineage) || hex.EncodeToString(pins.Lineage[:]) != (&SQLiteStore{runtimeID: lineage}).RuntimeLineageFingerprint() {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var head historyattestation.Head
	err = custodywitness.ReadClosedFixture(ctx, path, func(tx *sql.Tx) error {
		var app, version int
		var measuredLineage, measuredKind string
		if tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&app) != nil || app != 0x47434331 ||
			tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil || version != sqliteCurrentVersion ||
			tx.QueryRowContext(ctx, "SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&measuredLineage, &measuredKind) != nil ||
			measuredLineage != lineage || measuredKind != expectedKind {
			return historyattestation.ErrAttestation
		}
		var seq int64
		if err := tx.QueryRowContext(ctx, "SELECT record_sequence FROM native_domain_bindings WHERE domain_id=?", domainID).Scan(&seq); err != nil {
			return err
		}
		binding, err := nativeDomainRecord(tx, seq)
		if err != nil || binding.Spec.DomainID != domainID {
			return historyattestation.ErrAttestation
		}
		host, err := scanHostBinding(tx.QueryRowContext(ctx, "SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at FROM host_bindings WHERE host=?", binding.Spec.Host).Scan)
		if err != nil || host.Sequence != binding.Spec.HostBindingSequence {
			return historyattestation.ErrAttestation
		}
		scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{
			"native-owner-create-dispatch/v1", domainID, host.ServerKeyFingerprint,
			host.OriginFingerprint, host.ScopeFingerprint, binding.Spec.PolicyDigest, binding.Spec.OwnerServerLeaf,
		}, "\x00")))
		if scope != hex.EncodeToString(pins.Scope[:]) {
			return historyattestation.ErrAttestation
		}
		head, err = measureGuardedHistory(ctx, tx, pins)
		return err
	})
	if err != nil || ctx.Err() != nil {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	return historyattestation.Sign(historyattestation.Controller, pins, head, key)
}

// The whole audit stream includes the native final-grant burn and its exact
// step claim ID. Also hash the immutable joined enrollment, execution, consume,
// intent and receipt contents: audit alone does not contain the complete payloads.
// This v1 schema does not attest allocation, stop/resume, or retirement state.
var guardedHistoryColumns = []struct{ name, query string }{
	{"audit", "SELECT sequence,json_array(kind,request_key,recorded_at) FROM audit ORDER BY sequence"},
	{"native_domain_bindings", "SELECT record_sequence,json_array(domain_id,host,payload,payload_hash) FROM native_domain_bindings ORDER BY record_sequence"},
	{"native_executions", "SELECT record_sequence,json_array(permit_id,request_key,domain_id,native_name,payload,payload_hash) FROM native_executions ORDER BY record_sequence"},
	{"native_execution_consumptions", "SELECT record_sequence,json_array(permit_id,claim_id,consumed_at,owner_leaf) FROM native_execution_consumptions ORDER BY record_sequence"},
	{"native_operation_intents", "SELECT record_sequence,json_array(permit_id,step,claim_id,payload,payload_hash) FROM native_operation_intents ORDER BY record_sequence"},
	{"native_operation_receipts", "SELECT record_sequence,json_array(claim_id,kind,operation_id,domain_id,payload,payload_hash) FROM native_operation_receipts ORDER BY record_sequence"},
}

func guardedHistoryFrame(h hash.Hash, v []byte) {
	var size [8]byte
	binary.BigEndian.PutUint64(size[:], uint64(len(v)))
	h.Write(size[:])
	h.Write(v)
}

func measureGuardedHistory(ctx context.Context, tx *sql.Tx, pins historyattestation.Pins) (historyattestation.Head, error) {
	h := sha256.New()
	guardedHistoryFrame(h, []byte("guarded-controller-history/v1"))
	guardedHistoryFrame(h, pins.Scope[:])
	guardedHistoryFrame(h, pins.Lineage[:])
	var generation uint64
	left := guardedHistoryMaxRows
	for _, table := range guardedHistoryColumns {
		guardedHistoryFrame(h, []byte(table.name))
		tip, err := hashGuardedHistoryRows(ctx, tx, h, table.query, &left)
		if err != nil {
			return historyattestation.Head{}, err
		}
		if table.name == "audit" {
			generation = tip
		}
		if generation == 0 || tip > generation {
			return historyattestation.Head{}, historyattestation.ErrAttestation
		}
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	return historyattestation.Head{Generation: generation, Digest: digest}, nil
}

func hashGuardedHistoryRows(ctx context.Context, tx *sql.Tx, h hash.Hash, query string, left *int) (uint64, error) {
	rows, err := tx.QueryContext(ctx, query)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var tip int64
	for rows.Next() {
		var sequence int64
		var payload string
		*left = *left - 1
		if err := rows.Scan(&sequence, &payload); err != nil || sequence <= tip || *left < 0 || len(payload) > 65536 {
			return 0, historyattestation.ErrAttestation
		}
		tip = sequence
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(sequence))
		guardedHistoryFrame(h, n[:])
		guardedHistoryFrame(h, []byte(payload))
	}
	guardedHistoryFrame(h, nil) // explicit end-of-table marker
	return uint64(tip), rows.Err()
}
