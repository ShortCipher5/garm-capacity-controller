package brokerinput

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"net/url"
	"os"
	"syscall"
	"time"
)

// InspectStockApplyScope reads one committed recovery snapshot without opening
// the stock-apply writer. The source must be an existing, owner-private WAL
// journal with the independently configured lineage and controller identity.
// The result reports journal state only; it cannot settle or replay an operation.
func InspectStockApplyScope(ctx context.Context, path, lineage, identity string, scope [sha256.Size]byte, now time.Time) (StockApplyRecovery, error) {
	if scope == ([sha256.Size]byte{}) || now.IsZero() {
		return StockApplyRecovery{}, ErrStockApplyConflict
	}
	if ctx == nil || !validStockApplyLineage(lineage) || !validStockApplyLineage(identity) {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	absolute, err := stockApplyPath(path)
	if err != nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	info := stockApplyInspectFile(absolute)
	if info == nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}

	// Do not use immutable=1: that mode could ignore newer committed WAL pages.
	location := url.URL{Scheme: "file", Path: absolute, RawQuery: "mode=ro&_query_only=true&_txlock=deferred&_busy_timeout=2000"}
	db, err := sql.Open("sqlite3", location.String())
	if err != nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	defer tx.Rollback()
	var queryOnly, application, version int
	var mode, observedLineage, observedIdentity string
	if tx.QueryRowContext(ctx, "PRAGMA query_only").Scan(&queryOnly) != nil ||
		tx.QueryRowContext(ctx, "PRAGMA application_id").Scan(&application) != nil ||
		tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version) != nil ||
		tx.QueryRowContext(ctx, "PRAGMA journal_mode").Scan(&mode) != nil ||
		tx.QueryRowContext(ctx, "SELECT lineage FROM stock_apply_identity WHERE id=1").Scan(&observedLineage) != nil ||
		tx.QueryRowContext(ctx, "SELECT identity FROM stock_apply_binding WHERE id=1").Scan(&observedIdentity) != nil ||
		queryOnly != 1 || application != stockApplyApplicationID || version != 1 || mode != "wal" ||
		observedLineage != lineage || observedIdentity != identity {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	recovery, err := stockApplyRecoveryRead(tx, hex.EncodeToString(scope[:]), lineage)
	if err != nil {
		return StockApplyRecovery{}, err
	}
	if tx.Rollback() != nil || ctx.Err() != nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	if _, err := stockApplyPath(absolute); err != nil {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	if current := stockApplyInspectFile(absolute); current == nil || !os.SameFile(info, current) {
		return StockApplyRecovery{}, ErrStockApplyJournal
	}
	return recovery, nil
}

func stockApplyInspectFile(path string) os.FileInfo {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != uint32(os.Geteuid()) {
		return nil
	}
	return info
}
