package demandrepair

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"time"
)

const (
	ciMetadataSchemaObjects = 15
	// Schema v1 as emitted by SQLite from ciMetadataReceiptSchema. The sum
	// includes object types, names, owning tables and SQL, not page placement
	// or database bytes. Generated unique indexes contribute a NULL SQL
	// field. Changing DDL requires an explicit migration and updated contract.
	ciMetadataSchemaHash = "75c751d2c3f7233621aefe0552f9e28358e6a49a8e4973f23e304fe7246a92d3"
)

// A version/lineage value and SQLite's quick check alone do not validate the
// schema that enforces the durable replay and job guards. This check does not
// repair or adopt an unexpected schema, nor does it distinguish a trusted
// owner's older same-lineage snapshot from current state.
func ciMetadataSchemaCurrent(ctx context.Context, tx *sql.Tx) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	sum, ok := ciMetadataSchemaDigest(ctx, tx)
	if !ok || sum != ciMetadataSchemaHash {
		return false
	}
	var quick string
	if tx.QueryRowContext(ctx, "PRAGMA main.quick_check(1)").Scan(&quick) != nil || quick != "ok" {
		return false
	}
	var table, row, parent, constraint any
	err := tx.QueryRowContext(ctx, "PRAGMA main.foreign_key_check").Scan(&table, &row, &parent, &constraint)
	return errors.Is(err, sql.ErrNoRows) && ctx.Err() == nil
}

func ciMetadataSchemaDigest(ctx context.Context, tx *sql.Tx) (string, bool) {
	// Read at most one extra object and bounded prefixes to detect oversize
	// schema entries without materializing large values or sorting in SQLite.
	rows, err := tx.QueryContext(ctx, `
SELECT substr(type,1,129), substr(name,1,129), substr(tbl_name,1,129), substr(sql,1,4097)
FROM main.sqlite_schema LIMIT ?`, ciMetadataSchemaObjects+1)
	if err != nil {
		return "", false
	}
	defer rows.Close()
	type entry struct {
		typ, name, table string
		sql              sql.NullString
	}
	entries := make([]entry, 0, ciMetadataSchemaObjects)
	for rows.Next() {
		var e entry
		if rows.Scan(&e.typ, &e.name, &e.table, &e.sql) != nil || len(entries) == ciMetadataSchemaObjects ||
			len(e.typ) > 128 || len(e.name) > 128 || len(e.table) > 128 || len(e.sql.String) > 4096 {
			return "", false
		}
		entries = append(entries, e)
	}
	if rows.Err() != nil || len(entries) != ciMetadataSchemaObjects {
		return "", false
	}
	slices.SortFunc(entries, func(a, b entry) int {
		if c := strings.Compare(a.typ, b.typ); c != 0 {
			return c
		}
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return strings.Compare(a.table, b.table)
	})
	h := sha256.New()
	write := func(s string, present bool) {
		var prefix [4]byte
		size := ^uint32(0)
		if present {
			size = uint32(len(s))
		}
		binary.BigEndian.PutUint32(prefix[:], size)
		_, _ = h.Write(prefix[:])
		if present {
			_, _ = h.Write([]byte(s))
		}
	}
	for _, e := range entries {
		write(e.typ, true)
		write(e.name, true)
		write(e.table, true)
		write(e.sql.String, e.sql.Valid)
	}
	return hex.EncodeToString(h.Sum(nil)), true
}
