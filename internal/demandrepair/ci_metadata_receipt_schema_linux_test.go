package demandrepair

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

func TestMetadataReceiptReopenRequiresExactSchemaAndReferences(t *testing.T) {
	ctx := t.Context()
	for _, tc := range []struct {
		name, change string
	}{
		{"healthy", ""},
		{"missing guard", "DROP TRIGGER immutable_job_delete"},
		{"replaced guard", "DROP TRIGGER immutable_job_delete; CREATE TRIGGER immutable_job_delete BEFORE DELETE ON jobs BEGIN SELECT 1; END"},
		{"replaced index", "DROP INDEX replay_expiry; CREATE INDEX replay_expiry ON replays(id)"},
		{"unexpected schema object", "CREATE TABLE extra (id INTEGER) STRICT"},
		{"orphaned replay", "PRAGMA foreign_keys=OFF; INSERT INTO replays(replay,id,expires) VALUES(zeroblob(32),9001,1)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := ciReceiptTestPath(t)
			store, err := initializeCIMetadataReceiptStore(ctx, path)
			if err != nil {
				t.Fatal(err)
			}
			lineage := store.lineage
			if tc.change != "" {
				if _, err := store.db.ExecContext(ctx, tc.change); err != nil {
					t.Fatal(err)
				}
			}
			if err := store.close(); err != nil {
				t.Fatal(err)
			}
			before, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			reopened, err := openCIMetadataReceiptStore(ctx, path, lineage)
			if tc.change == "" {
				if err != nil || reopened == nil {
					t.Fatalf("canonical ledger rejected: %v", err)
				}
			} else if reopened != nil || !errors.Is(err, ErrObservation) {
				t.Errorf("mismatched ledger accepted: %v", err)
			}
			if reopened != nil {
				_ = reopened.close()
			}
			after, err := os.ReadFile(path)
			if err != nil || !bytes.Equal(before, after) {
				t.Fatalf("ledger rewritten or removed: %v", err)
			}
		})
	}
}
