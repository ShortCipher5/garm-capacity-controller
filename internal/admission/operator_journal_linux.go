package admission

import (
	"database/sql"
	"encoding/json"
	"time"
)

// Independent operator records use the existing immediate transaction,
// audit sequence and active writer generation. Keep the original operation
// identity for readback. Documents never contain bearer credentials.
var operatorJournal = observationCatalog{table: "operator_journal", ddl: []string{
	`CREATE TABLE operator_journal (seq INTEGER PRIMARY KEY REFERENCES audit(sequence), generation INTEGER NOT NULL, operation TEXT UNIQUE NOT NULL, actor TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL, subject TEXT NOT NULL, document BLOB NOT NULL) STRICT`,
	`CREATE INDEX operator_scope ON operator_journal(kind,scope,subject,seq)`,
	`CREATE INDEX operator_history ON operator_journal(kind,seq)`,
}}

func appendOperator(tx *sql.Tx, now time.Time, generation uint64, operation, actor, kind, scope, subject string, doc any) (int64, error) {
	if !nonZeroDigest(operation) || !nonZeroDigest(actor) || generation == 0 {
		return 0, ErrDenied
	}
	raw, err := json.Marshal(doc)
	if err != nil || len(raw) > 1<<20 {
		return 0, ErrDenied
	}
	if _, err = operatorJournal.check(tx, true); err != nil {
		return 0, err
	}
	if err = sqliteAudit(tx, kind, operation, now); err != nil {
		return 0, err
	}
	var seq int64
	if err = tx.QueryRow("SELECT last_insert_rowid()").Scan(&seq); err != nil {
		return 0, err
	}
	_, err = tx.Exec("INSERT INTO operator_journal VALUES(?,?,?,?,?,?,?,?)", seq, generation, operation, actor, kind, scope, subject, raw)
	return seq, err
}
