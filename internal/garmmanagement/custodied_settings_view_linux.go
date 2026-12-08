package garmmanagement

import (
	"context"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// CustodiedSettingsSource is the read-only part of an already authenticated
// management session. Its identity is local metadata, not a fresh network read.
type CustodiedSettingsSource interface {
	ManagementIdentity() string
	Snapshot(context.Context) (garmapi.ManagementSnapshot, error)
}

// CustodiedSettingsView has no binding initializer, mutation or replay methods.
// It reads the existing journal held by the caller's protected owner.
type CustodiedSettingsView struct {
	remote   CustodiedSettingsSource
	custody  *WriterCustody
	journal  *Journal
	identity string
	gate     chan struct{}
}

// NewCustodiedSettingsView requires the exact original management identity in
// the same query-only snapshot that matches the retained local checkpoint. It
// never runs the normal writable manager's bind-or-initialize transaction. This
// local preflight does not qualify a deployment, issue a lease or clear a hold.
func NewCustodiedSettingsView(ctx context.Context, remote CustodiedSettingsSource, custody *WriterCustody, journal *Journal) (*CustodiedSettingsView, error) {
	if ctx == nil || ctx.Err() != nil || remote == nil || custody == nil || journal == nil {
		return nil, ErrWriterCustodyUnavailable
	}
	identity := remote.ManagementIdentity()
	if !validJournalLineage(identity) {
		return nil, ErrWriterCheckpointMismatch
	}
	v := &CustodiedSettingsView{remote: remote, custody: custody, journal: journal, identity: identity, gate: make(chan struct{}, 1)}
	if err := v.check(ctx); err != nil {
		return nil, err
	}
	return v, nil
}

// check revalidates the original local owner and supervised identity. It is a
// point-in-time bracket, not an external lease spanning a network exchange.
func (v *CustodiedSettingsView) check(ctx context.Context) error {
	if v == nil || ctx == nil || ctx.Err() != nil || v.custody == nil || v.journal == nil || v.remote == nil {
		return ErrWriterCustodyUnavailable
	}
	if v.remote.ManagementIdentity() != v.identity {
		return ErrWriterCheckpointMismatch
	}
	_, err := v.custody.checkedCheckpoint(ctx, v.journal, v.identity)
	return err
}

func (v *CustodiedSettingsView) Status(ctx context.Context) (Status, error) {
	if err := v.check(ctx); err != nil {
		return Status{}, err
	}
	status, err := v.status(ctx)
	if err != nil {
		return Status{}, err
	}
	if err := v.check(ctx); err != nil {
		return Status{}, err
	}
	return status, nil
}

func (v *CustodiedSettingsView) status(ctx context.Context) (Status, error) {
	pending, err := v.journal.Pending(ctx)
	if err != nil {
		return Status{}, err
	}
	return Status{WriteBlocked: len(pending) != 0, Pending: pending}, nil
}

func (v *CustodiedSettingsView) Snapshot(ctx context.Context) (Snapshot, error) {
	if v == nil || v.gate == nil || ctx == nil {
		return Snapshot{}, ErrWriterCustodyUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	select {
	case v.gate <- struct{}{}:
		defer func() { <-v.gate }()
	case <-ctx.Done():
		return Snapshot{}, ErrJournal
	}
	if err := v.check(ctx); err != nil {
		return Snapshot{}, err
	}
	snapshot, err := v.remote.Snapshot(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	status, err := v.status(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if err := v.check(ctx); err != nil {
		return Snapshot{}, err
	}
	snapshot.WritesEnabled = false
	return Snapshot{ManagementSnapshot: snapshot, Status: status}, nil
}

func (v *CustodiedSettingsView) RecentScopedIntents(ctx context.Context, limit int, pools, repositories []string) ([]Intent, error) {
	if err := v.check(ctx); err != nil {
		return nil, err
	}
	items, err := v.journal.recentScopedIntents(ctx, limit, pools, repositories)
	if err != nil {
		return nil, err
	}
	if err := v.check(ctx); err != nil {
		return nil, err
	}
	return items, nil
}
