package observations

import (
	"context"
	"os"
)

// Verify inspects a compatible observation archive without loading any
// dispatch capabilities. This does not verify an admission database.
func Verify(ctx context.Context, directory, lineage string) error {
	a, err := Open(directory, lineage, false)
	if err != nil {
		return err
	}
	defer a.Close()
	var result string
	if a.db.QueryRowContext(ctx, "PRAGMA quick_check").Scan(&result) != nil || result != "ok" {
		return ErrArchive
	}
	_, err = a.Query(ctx, Filter{Coverage: true, Limit: 1})
	return err
}

// Backup asks SQLite for a consistent snapshot. The destination must be a
// separate private directory. Never replace an existing copy.
func Backup(ctx context.Context, directory, lineage, destination string) error {
	return BackupLimited(ctx, directory, lineage, destination, 0)
}
func BackupLimited(ctx context.Context, directory, lineage, destination string, limit int64) error {
	a, err := Open(directory, lineage, true)
	if err != nil {
		return err
	}
	defer a.Close()
	if limit > 0 {
		var bytes int64
		if a.db.QueryRowContext(ctx, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size").Scan(&bytes) != nil || bytes < 1 || bytes > limit {
			return ErrArchive
		}
	}
	path, err := databasePath(destination)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_EXCL|os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return ErrArchive
	}
	defer f.Close()
	if _, err := a.db.ExecContext(ctx, "VACUUM INTO ?", path); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	d, err := os.Open(destination)
	if err != nil {
		return err
	}
	defer d.Close()
	if err := d.Sync(); err != nil {
		return err
	}
	return Verify(ctx, destination, lineage)
}
