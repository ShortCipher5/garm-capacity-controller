package brokerinput

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"time"
)

// StockApplyObserver exposes journal snapshots but no mutation or dispatch methods.
// Opening and observing never acquire the writer connection. The private path,
// independently configured lineage and owner binding are checked on every read.
type StockApplyObserver struct {
	reader *StockApplyController
}

func OpenStockApplyObserver(ctx context.Context, path, lineage, identity string) (*StockApplyObserver, error) {
	if !validStockApplyLineage(lineage) || !validStockApplyLineage(identity) {
		return nil, ErrStockApplyJournal
	}
	absolute, err := stockApplyPath(path)
	if err != nil {
		return nil, err
	}
	j := &stockApplyJournal{path: absolute, lineage: lineage, observerIdentity: identity}
	if err := j.readTransaction(ctx, func(*sql.Tx) error { return nil }); err != nil {
		return nil, err
	}
	return &StockApplyObserver{reader: &StockApplyController{journal: j, gate: make(chan struct{}, 1)}}, nil
}

func (o *StockApplyObserver) RecoverScope(ctx context.Context, scope [sha256.Size]byte, now time.Time) (StockApplyRecovery, error) {
	return o.reader.RecoverScope(ctx, scope, now)
}

func (o *StockApplyObserver) View(ctx context.Context, scope [sha256.Size]byte, eval StockApplyEvaluation) (StockApplyView, error) {
	return o.reader.View(ctx, scope, eval)
}

func (o *StockApplyObserver) AdmitScopeWork(ctx context.Context, scope [sha256.Size]byte, now time.Time) error {
	return o.reader.AdmitScopeWork(ctx, scope, now)
}
