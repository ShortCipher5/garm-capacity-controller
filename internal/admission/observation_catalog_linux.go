package admission

import "database/sql"

// Historical writers share the authority database. They may write only when
// the exact expected table and explicit indexes exist, without attached
// triggers or connection-local objects shadowing the table.
type observationCatalog struct {
	table string
	ddl   []string
}

func (c observationCatalog) check(tx *sql.Tx, initialize bool) (bool, error) {
	var shadow bool
	if err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM sqlite_temp_schema WHERE tbl_name=? OR name=?)", c.table, c.table).Scan(&shadow); err != nil {
		return false, err
	}
	if shadow {
		return false, ErrDenied
	}
	rows, err := tx.Query("SELECT sql FROM main.sqlite_schema WHERE tbl_name=? AND sql IS NOT NULL", c.table)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	found := map[string]bool{}
	for rows.Next() {
		var ddl string
		if err := rows.Scan(&ddl); err != nil {
			return false, err
		}
		found[ddl] = true
	}
	if err := rows.Err(); err != nil {
		return false, err
	}
	if len(found) == 0 {
		if !initialize {
			return false, nil
		}
		for _, ddl := range c.ddl {
			if _, err := tx.Exec(ddl); err != nil {
				return false, err
			}
		}
		return true, nil
	}
	if len(found) != len(c.ddl) {
		return false, ErrDenied
	}
	for _, ddl := range c.ddl {
		if !found[ddl] {
			return false, ErrDenied
		}
	}
	return true, nil
}
