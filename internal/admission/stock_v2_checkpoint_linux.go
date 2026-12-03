//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

const offlineStockV2CheckpointFormat = "stock-original-charged-checkpoint/v2"

// OfflineStockV2CheckpointScope selects exactly one pre-existing charged
// original. The caller must obtain all pins independently of the read and
// independently of the provider request. These values are not authorization.
type OfflineStockV2CheckpointScope struct {
	LineageFingerprint   string
	Authority            StockProviderAuthority
	PermitID, RequestKey string
	Host                 HostBinding
	Handle               stockhandle.Handle
}

// ReadOfflineStockV2Checkpoint returns only the digest of current, bounded
// offline ledger evidence for the independently selected original. The
// complete scope is checked inside the same read as its receipt and charge.
// This is not a lease, rollback fence, owner proof or permission to mutate;
// independent callers must read again for each fresh comparison.
func (s *SQLiteStore) ReadOfflineStockV2Checkpoint(ctx context.Context, scope OfflineStockV2CheckpointScope) ([32]byte, error) {
	return readOfflineStockV2Checkpoint(ctx, s, offlineStockV2CheckpointScope{
		Create: stockAdmissionCheckpointScope{
			LineageFingerprint: scope.LineageFingerprint,
			Role:               "offline",
			Authority:          scope.Authority,
			PermitID:           scope.PermitID,
			RequestKey:         scope.RequestKey,
		},
		Host:   scope.Host,
		Handle: scope.Handle,
	})
}

// offlineStockV2CheckpointScope is independently selected. The full host
// binding, lineage, and set of originals are comparison pins, not values
// discovered through the checkpoint.
type offlineStockV2CheckpointScope struct {
	Create stockAdmissionCheckpointScope
	Host   HostBinding
	Handle stockhandle.Handle
}

type offlineStockV2CheckpointProjection struct {
	Format    string
	Admission stockAdmissionCheckpointProjection
	Host      HostBinding
	Handle    string
	Create    StockCreateHandleRecord
	Identity  StockIdentityReceipt
}

// readOfflineStockV2Checkpoint commits one exact still-charged original from
// a coherent, physically read-only v32 transaction. It deliberately refuses
// all retirement or deletion states; it does not reconstruct an owner, grant
// a reconnect, authorize an operation, or attest against filesystem rollback.
func readOfflineStockV2Checkpoint(parent context.Context, s *SQLiteStore, scope offlineStockV2CheckpointScope) ([32]byte, error) {
	refuse := func() ([32]byte, error) { return [32]byte{}, errStockAdmissionCheckpoint }
	if parent == nil || parent.Err() != nil || s == nil || s.runtimeFile == nil || s.RuntimeLineageBound() ||
		scope.Create.Role != "offline" || !bindingFingerprint(scope.Create.LineageFingerprint) ||
		scope.Handle.String() == "" || !validHostBinding(scope.Host) ||
		scope.Host.Sequence <= 0 || scope.Host.ObservedAt.IsZero() {
		return refuse()
	}
	sameFile := func() bool {
		info, err := os.Lstat(s.path)
		return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0077 == 0 && os.SameFile(info, s.runtimeFile)
	}
	ctx, cancel := context.WithTimeout(parent, stockAdmissionCheckpointBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	active := func() bool { return ctx.Err() == nil && time.Now().Before(deadline) }
	if !sameFile() || !active() {
		return refuse()
	}
	var out [32]byte
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if !active() {
			return errStockAdmissionCheckpoint
		}
		base, err := projectStockAdmissionCheckpoint(ctx, tx, scope.Create)
		if err != nil || !base.Ready || !active() {
			return errStockAdmissionCheckpoint
		}
		config, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil || !ready || epoch != base.CurrentEpoch || !sqliteObservationsFresh(config, s.now()) {
			return errStockAdmissionCheckpoint
		}
		record, identity, err := confirmedOfflineStockCreateLineage(tx, scope.Create.Authority, scope.Handle)
		if err != nil || record.PermitID != scope.Create.PermitID || record.RequestKey != scope.Create.RequestKey ||
			record.Host != scope.Host.Host || record.HostBindingSequence != scope.Host.Sequence ||
			base.Charge.Host != record.Host {
			return errStockAdmissionCheckpoint
		}
		host, err := scanHostBinding(tx.QueryRowContext(ctx, `SELECT host,server_key,origin,scope,server_name,server_version,bound_sequence,bound_at
FROM host_bindings WHERE host=?`, scope.Host.Host).Scan)
		if err != nil || !host.Matches(scope.Host) || host.Sequence != scope.Host.Sequence ||
			!host.ObservedAt.Equal(scope.Host.ObservedAt) || !nativeAuditMatches(tx, host.Sequence, "host_identity_bound", host.Host) {
			return errStockAdmissionCheckpoint
		}
		p := offlineStockV2CheckpointProjection{Format: offlineStockV2CheckpointFormat, Admission: base,
			Host: host, Handle: scope.Handle.String(), Create: record, Identity: identity}
		raw, err := json.Marshal(p)
		if err != nil || len(raw) > 16384 || !active() || !sqliteObservationsFresh(config, s.now()) {
			return errStockAdmissionCheckpoint
		}
		out = sha256.Sum256(append([]byte(offlineStockV2CheckpointFormat+"\x00"), raw...))
		return nil
	})
	if err != nil || !sameFile() || !active() || s.closed.Load() || s.poisoned.Load() {
		return refuse()
	}
	return out, nil
}
