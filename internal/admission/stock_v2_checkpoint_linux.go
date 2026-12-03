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

// OfflineStockV2CheckpointObservation retains only a charge digest and the
// local freshness bounds of the exact snapshot that produced it. It is not a
// lease, current-state guarantee, persistence format or permission.
type OfflineStockV2CheckpointObservation struct {
	store                                *SQLiteStore
	digest                               [32]byte
	sampledWall, wallCutoff, localCutoff time.Time
}

// Digest returns zero once the snapshot's observations expire on either
// clock, or if the ledger is no longer readable. It performs no new query.
func (o OfflineStockV2CheckpointObservation) Digest() [32]byte {
	if o.store == nil || o.store.closed.Load() || o.store.poisoned.Load() {
		return [32]byte{}
	}
	wall := o.store.now().UTC()
	if wall.Before(o.sampledWall) || !wall.Before(o.wallCutoff) || !time.Now().Before(o.localCutoff) {
		return [32]byte{}
	}
	return o.digest
}

func sealOfflineStockV2Checkpoint(s *SQLiteStore, config Config, digest [32]byte, localNow, wallNow time.Time) OfflineStockV2CheckpointObservation {
	var cutoff time.Time
	for _, host := range config.Hosts {
		end := host.ObservedAt.UTC().Add(config.MaxObservationAge)
		if host.ObservedAt.After(wallNow) || !wallNow.Before(end) {
			return OfflineStockV2CheckpointObservation{}
		}
		if cutoff.IsZero() || end.Before(cutoff) {
			cutoff = end
		}
	}
	if cutoff.IsZero() {
		return OfflineStockV2CheckpointObservation{}
	}
	return OfflineStockV2CheckpointObservation{s, digest, wallNow, cutoff, localNow.Add(cutoff.Sub(wallNow))}
}

// ReadOfflineStockV2Checkpoint returns only the digest of current, bounded
// offline ledger evidence for the independently selected original. The
// complete scope is checked inside the same read as its receipt and charge.
// This is not a lease, rollback fence, owner proof or permission to mutate;
// independent callers must read again for each fresh comparison.
func (s *SQLiteStore) ReadOfflineStockV2Checkpoint(ctx context.Context, scope OfflineStockV2CheckpointScope) ([32]byte, error) {
	observation, err := s.ObserveOfflineStockV2Checkpoint(ctx, scope)
	if err != nil {
		return [32]byte{}, err
	}
	if digest := observation.Digest(); digest != ([32]byte{}) {
		return digest, nil
	}
	return [32]byte{}, errStockAdmissionCheckpoint
}

// ObserveOfflineStockV2Checkpoint returns a read-only snapshot commitment
// with an enforceable local freshness cutoff for a bounded composition.
func (s *SQLiteStore) ObserveOfflineStockV2Checkpoint(ctx context.Context, scope OfflineStockV2CheckpointScope) (OfflineStockV2CheckpointObservation, error) {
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
func readOfflineStockV2Checkpoint(parent context.Context, s *SQLiteStore, scope offlineStockV2CheckpointScope) (OfflineStockV2CheckpointObservation, error) {
	refuse := func() (OfflineStockV2CheckpointObservation, error) {
		return OfflineStockV2CheckpointObservation{}, errStockAdmissionCheckpoint
	}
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
	var out OfflineStockV2CheckpointObservation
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
		if err != nil || len(raw) > 16384 || !active() {
			return errStockAdmissionCheckpoint
		}
		// Take the monotonic sample first so measuring the wall clock cannot
		// extend the expiry. Metadata stays from this very read snapshot.
		localNow := time.Now()
		digest := sha256.Sum256(append([]byte(offlineStockV2CheckpointFormat+"\x00"), raw...))
		out = sealOfflineStockV2Checkpoint(s, config, digest, localNow, s.now().UTC())
		if out.store == nil {
			return errStockAdmissionCheckpoint
		}
		return nil
	})
	if err != nil || !sameFile() || out.Digest() == ([32]byte{}) || !active() {
		return refuse()
	}
	return out, nil
}
