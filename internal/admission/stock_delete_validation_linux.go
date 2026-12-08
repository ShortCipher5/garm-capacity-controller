package admission

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

// ErrStockDeleteIdentity deliberately does not distinguish a missing handle
// from another scope, held state or unverifiable identity.
var ErrStockDeleteIdentity = errors.New("original stock runner identity unavailable; retain charge")

type StockDeleteReadDisposition uint8

const (
	StockDeleteReadUnknown StockDeleteReadDisposition = iota
	StockDeleteReadClear
	StockDeleteReadHeld
	StockDeleteReadCancelled
)

// StockDeleteReadSubject identifies one exact original stock allocation.
// Generation is an independently authenticated physical incarnation marker
// retained at CREATE and compared to the current observation. It must not be
// derived from the runner name, inferred from ResourceID alone, or copied
// from the historical record onto the current observation.
type StockDeleteReadSubject struct {
	Authority                            StockProviderAuthority
	PermitID, RequestKey                 string
	Host                                 string
	HostBindingSequence                  int64
	DomainID, NativeName                 string
	ResourceID, Generation               string
	CreateOperationID, StartOperationID  string
	StockInstanceID, StockSourceIdentity string
}

// StockDeleteHandleObservation joins a durable original and an authenticated
// current subject with the decision about holds/cancellation for that same
// handle. ObservedAt is the trusted reader's local time of current observation.
type StockDeleteHandleObservation struct {
	Handle                   stockhandle.Handle
	DurableOriginal, Current StockDeleteReadSubject
	Disposition              StockDeleteReadDisposition
	ObservedAt               time.Time
}

// StockDeleteIdentityRead is a trusted read boundary, not request JSON and not
// a sequence of arbitrary fallback queries. An adapter must authenticate
// current physical identity independently and obtain the original, hold and
// cancellation facts under one admitted read fence, as StockDeleteBindingRead
// does; an adapter unable to do so must report unknown or an error. It must
// honor cancellation itself; this check cannot force a noncooperative reader
// to return. No adapter is installed in any executable.
type StockDeleteIdentityRead func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteHandleObservation, error)

// CheckStockDeleteHandle verifies the opaque handle and independently pinned
// scope against one fresh read. An affirmative match is not DELETE authority,
// fencing against a later change, evidence of an idle job, or permission to
// free capacity. The scope must come from independently authenticated ingress
// matched to the original CREATE role; an existing generic DELETE role alone
// does not establish that mapping. Never translate a legacy name here.
func CheckStockDeleteHandle(ctx context.Context, authority StockProviderAuthority, rawHandle string, read StockDeleteIdentityRead) error {
	if ctx == nil || ctx.Err() != nil || read == nil || !validStockDeleteReadAuthority(authority) {
		return ErrStockDeleteIdentity
	}
	handle, err := stockhandle.Parse(rawHandle)
	if err != nil {
		return ErrStockDeleteIdentity
	}
	began := time.Now()
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	deadline, haveDeadline := readCtx.Deadline()
	if !haveDeadline || !began.Before(deadline) {
		return ErrStockDeleteIdentity
	}
	got, err := read(readCtx, authority, handle)
	ended := time.Now()
	if err != nil || readCtx.Err() != nil || got.Handle != handle ||
		got.Disposition != StockDeleteReadClear || !stockDeleteReadInWindow(began, ended, deadline, got.ObservedAt) ||
		got.DurableOriginal.Authority != authority || got.Current != got.DurableOriginal ||
		!validStockDeleteReadSubject(got.DurableOriginal) {
		return ErrStockDeleteIdentity
	}
	return nil
}

// The active deadline is a separate bound from ctx.Err: the runtime may not
// have delivered its timer callback yet when the reader returns.
func stockDeleteReadInWindow(began, ended, deadline, observed time.Time) bool {
	return ended.Before(deadline) && !observed.Before(began) && !observed.After(ended)
}

func validStockDeleteReadAuthority(a StockProviderAuthority) bool {
	return bindingName(a.Controller) && bindingName(a.PoolID) && bindingName(a.ProviderName) && stockDeleteNonzeroDigest(a.ClientFingerprint)
}

func stockDeleteNonzeroDigest(v string) bool {
	return bindingFingerprint(v) && v != strings.Repeat("0", 64)
}

func validStockDeleteReadSubject(s StockDeleteReadSubject) bool {
	if !bindingName(s.Host) || s.HostBindingSequence <= 0 || len(s.PermitID) != 32 ||
		!stockDeleteNonzeroDigest(s.DomainID) || !stockDeleteNonzeroDigest(s.StockSourceIdentity) ||
		!stockDeleteNativeName(s.NativeName) || !routeUUID(s.StockInstanceID) ||
		!routeUUID(s.ResourceID) || !routeUUID(s.Generation) ||
		!routeUUID(s.CreateOperationID) || !routeUUID(s.StartOperationID) || s.CreateOperationID == s.StartOperationID {
		return false
	}
	permit, err := hex.DecodeString(s.PermitID)
	return err == nil && len(permit) == 16 && hex.EncodeToString(permit) == s.PermitID && s.PermitID != strings.Repeat("0", 32) &&
		s.RequestKey == executionKey(ExecutionImage{Controller: s.Authority.Controller, Name: s.NativeName}, s.Authority.PoolID)
}

func stockDeleteNativeName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' && i > 0) {
			return false
		}
	}
	return true
}

// StockDeleteCurrentObservation is the independently authenticated current
// half of the DELETE identity join: the exact physical incarnation and
// ownership as observed now, plus the reader's local observation time. It must
// never be copied from the durable original or derived from a name, labels or
// a current provider listing. Hold/cancel state is not accepted from the
// reader; it is derived from the ledger under the same admitted read fence.
type StockDeleteCurrentObservation struct {
	Subject    StockDeleteReadSubject
	ObservedAt time.Time
}

// StockDeleteCurrentRead supplies current evidence for one exact original
// handle. The reader authenticates the physical incarnation and ownership
// independently; this boundary cannot force a noncooperative reader to return.
type StockDeleteCurrentRead func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteCurrentObservation, error)

// StockDeleteBindingRead joins the durable original binding, the ledger's
// hold/cancel state and independently authenticated current evidence under one
// admitted read fence: a single physically read-only transaction that requires
// a reconciled, fresh ledger and exact private journal, derives the original
// and the disposition from the same snapshot, and brackets the current
// evidence read inside that fence. A missing, ambiguous or conflicting binding
// holds. An affirmative match is still not DELETE authority, fencing against a
// later change, job quiescence or permission to free capacity.
//
// The durable generation is taken only from the atomically confirmed
// v2 CREATE lineage. The independently authenticated current reader still
// needs separate qualification and is not installed by this join.
func (s *SQLiteStore) StockDeleteBindingRead(current StockDeleteCurrentRead) StockDeleteIdentityRead {
	return func(ctx context.Context, authority StockProviderAuthority, handle stockhandle.Handle) (StockDeleteHandleObservation, error) {
		if s == nil || current == nil {
			return StockDeleteHandleObservation{}, ErrStockDeleteIdentity
		}
		var out StockDeleteHandleObservation
		err := s.readTransaction(ctx, func(tx *sql.Tx) error {
			if s.requireBrokerAuthority(tx) != nil || !s.preparedStockDispatchForStore(tx) {
				return ErrStockDeleteIdentity
			}
			config, ready, epoch, _, err := sqliteMetadata(tx)
			if err != nil || !ready || epoch == int64(1<<63-1) || !sqliteObservationsFresh(config, s.now()) {
				return ErrStockDeleteIdentity
			}
			record, identity, err := confirmedOfflineStockCreateLineage(tx, authority, handle)
			if err != nil || !routeUUID(identity.Record.Generation) {
				return ErrStockDeleteIdentity
			}
			disposition, err := stockDeleteFenceDisposition(tx, record)
			if err != nil {
				return err
			}
			now, err := current(ctx, authority, handle)
			if err != nil {
				return err
			}
			out = StockDeleteHandleObservation{
				Handle: handle,
				DurableOriginal: StockDeleteReadSubject{
					Authority: record.Authority, PermitID: record.PermitID, RequestKey: record.RequestKey,
					Host: record.Host, HostBindingSequence: record.HostBindingSequence, DomainID: record.DomainID,
					NativeName: record.NativeName, ResourceID: record.ResourceID, Generation: identity.Record.Generation,
					CreateOperationID: record.CreateOperationID, StartOperationID: record.StartOperationID,
					StockInstanceID: record.StockInstanceID, StockSourceIdentity: record.StockSourceIdentity,
				},
				Current: now.Subject, Disposition: disposition, ObservedAt: now.ObservedAt,
			}
			return nil
		})
		if err != nil {
			return StockDeleteHandleObservation{}, err
		}
		return out, nil
	}
}

// stockDeleteFenceDisposition derives the hold/cancel state for the original
// request inside the same read fence as the original binding. A cancellation
// tombstone is reported as cancelled; a release, retirement intent, deleting
// marker or inactive reservation is a hold, never a clear. An accounting
// tombstone is not proof the instance or its storage is gone.
func stockDeleteFenceDisposition(tx *sql.Tx, record StockCreateHandleRecord) (StockDeleteReadDisposition, error) {
	var cancelled bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM cancellations WHERE request_key=?)", record.RequestKey).Scan(&cancelled); err != nil {
		return StockDeleteReadUnknown, err
	}
	if cancelled {
		return StockDeleteReadCancelled, nil
	}
	var held bool
	if err := tx.QueryRow(`SELECT NOT EXISTS(SELECT 1 FROM reservations WHERE request_key=? AND state IN ('creating','idle','running'))
OR EXISTS(SELECT 1 FROM releases WHERE request_key=?)
OR EXISTS(SELECT 1 FROM retirement_intents WHERE request_key=?)
OR EXISTS(SELECT 1 FROM native_retirement_intents WHERE permit_id=?)
OR EXISTS(SELECT 1 FROM audit WHERE kind='deleting_marked' AND request_key=?)`,
		record.RequestKey, record.RequestKey, record.RequestKey, record.PermitID, record.RequestKey).Scan(&held); err != nil {
		return StockDeleteReadUnknown, err
	}
	if held {
		return StockDeleteReadHeld, nil
	}
	return StockDeleteReadClear, nil
}
