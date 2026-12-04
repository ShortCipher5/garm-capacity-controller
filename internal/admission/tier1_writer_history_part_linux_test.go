//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTier1WriterHistoryPartSeparatesSameGenerationAndAuditSequence(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	path, identity := filepath.Join(dir, "ledger.db"), filepath.Join(dir, "lineage")
	const pool = "11111111-1111-4111-8111-111111111111"
	if err := InitializeActiveTier1SQLite(ctx, path, identity, tier1ActiveTestConfig(pool, "66666666-6666-4666-8666-666666666666")); err != nil {
		t.Fatal(err)
	}
	unactivated, err := OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := unactivated.ReadTier1WriterHistoryPart(ctx); got != (Tier1WriterHistoryPart{}) || !errors.Is(err, errTier1WriterHistoryPart) {
		t.Fatal("unactivated view did not fail closed")
	}
	pin := func(ch string) string { return strings.Repeat(ch, 64) }
	spec := Tier1ActivationSpec{
		Version: Tier1ActiveActivationVersion, LineageID: tier1ReadLineageFile(t, identity),
		ControllerID: "controller", WriterAuthorityID: pin("1"),
		GatewayClientLeaf: pin("2"), AllocatorClientLeaf: pin("3"), OperatorClientLeaf: pin("4"),
		QualificationID: pin("5"),
		Owners: []Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: 1, DomainID: pin("6"), PolicyDigest: pin("7"),
			OwnerClientLeaf: pin("8"), OwnerServerLeaf: pin("9"),
		}},
		Scopes: []Tier1ScopePin{{
			GroupID: "group-a", RepositoryID: "repo-a", PoolID: pool, Host: "host-a",
			Authority: StockProviderAuthority{Controller: "controller", PoolID: pool, ProviderName: "provider-a", ClientFingerprint: pin("a")},
		}},
	}
	if err := ValidateTier1ActivationSpec(spec); err != nil {
		t.Fatal(err)
	}
	body, digest, err := canonicalTier1ActivationPayload(spec)
	if err != nil {
		t.Fatal(err)
	}
	// This is deliberately only a local data fixture for the measurement,
	// not a test of activation/enrollment authority or of restoring v33.
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	var sequence int64
	if err := unactivated.transaction(ctx, func(tx *sql.Tx) error {
		if err := sqliteAudit(tx, "history_part_fixture", spec.QualificationID, now); err != nil {
			return err
		}
		if err := tx.QueryRow("SELECT MAX(sequence) FROM audit").Scan(&sequence); err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO tier1_active_activations VALUES(1,?,?,?,?,?,?,?)`,
			spec.LineageID, spec.WriterAuthorityID, spec.ControllerID, spec.QualificationID, body, digest, sequence); err != nil {
			return err
		}
		_, err := tx.Exec(`INSERT INTO tier1_writer_authority VALUES(1,1,?,'active',0,?,?)`,
			spec.WriterAuthorityID, sequence, now.Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := unactivated.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := OpenActiveTier1WriterSQLite(ctx, path, identity, spec.WriterAuthorityID)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// Keep the authority row unchanged when recording the outcome, including
	// updated_at, so only the added receipt can explain the next digest.
	s.now = func() time.Time { return now }
	read := func() Tier1WriterHistoryPart {
		t.Helper()
		p, err := s.ReadTier1WriterHistoryPart(ctx)
		if err != nil || p.LineageID() != spec.LineageID || p.ActivationHash() != digest ||
			p.AuthorityID() != spec.WriterAuthorityID || p.WriterGeneration() != 1 || p.Digest() == ([32]byte{}) {
			t.Fatalf("incorrect v33 projection: %+v, %v", p, err)
		}
		var sameSequence int64
		if err := s.db.QueryRow("SELECT MAX(sequence) FROM audit").Scan(&sameSequence); err != nil || sameSequence != sequence {
			t.Fatalf("fixture must retain the same audit sequence: %d (%v)", sameSequence, err)
		}
		return p
	}
	first := read()
	if again := read(); first != again {
		t.Fatal("stable state or read-only measurement varied")
	}
	env := Tier1WriterEnvelope{
		OperationID: pin("b"), Generation: 1, Role: Tier1RoleGateway,
		CallerFingerprint: spec.GatewayClientLeaf, OpKind: "test_outcome", RequestDigest: pin("c"),
	}
	if _, _, _, err := s.RecordActiveTier1OperationOutcome(ctx, env, struct{ Outcome string }{"committed"}); err != nil {
		t.Fatal(err)
	}
	second := read()
	if second.Digest() == first.Digest() {
		t.Fatal("same-generation and same-audit-tip outcome did not change history")
	}
	if _, err := s.db.Exec("UPDATE metadata SET ready=1-ready WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	third := read()
	if third.Digest() == second.Digest() {
		t.Fatal("same-generation and same-audit-tip readiness change did not affect digest")
	}
	if _, err := s.db.Exec("UPDATE tier1_writer_authority SET status='fenced',grants_paused=1 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	fenced := read()
	if fenced.Digest() == third.Digest() {
		t.Fatal("same-generation authority fence did not affect digest")
	}

	// A lazily installed table is classified even when absent. Once
	// created it must enter the digest, even with zero business rows.
	if _, err := s.db.Exec(`CREATE TABLE host_bootstrap_operations(target_id TEXT PRIMARY KEY,digest TEXT NOT NULL,request_id TEXT UNIQUE NOT NULL,state TEXT NOT NULL,attempts INTEGER NOT NULL)`); err != nil {
		t.Fatal(err)
	}
	withOptional := read()
	if withOptional.Digest() == fenced.Digest() {
		t.Fatal("optional table presence was not measured")
	}
	if _, err := s.db.Exec(`INSERT INTO host_bootstrap_operations VALUES('host','digest','request','pending',1)`); err != nil {
		t.Fatal(err)
	}
	withOptionalRow := read()
	if withOptionalRow.Digest() == withOptional.Digest() {
		t.Fatal("known optional operation history was not measured")
	}

	// A reviewed scope cannot silently ignore an evolution of the application
	// catalog. Error remains generic and result stays zero (no ledger data).
	if _, err := s.db.Exec("CREATE TABLE unclassified_history(id INTEGER PRIMARY KEY) STRICT"); err != nil {
		t.Fatal(err)
	}
	refused := func() {
		t.Helper()
		if got, err := s.ReadTier1WriterHistoryPart(ctx); got != (Tier1WriterHistoryPart{}) || !errors.Is(err, errTier1WriterHistoryPart) {
			t.Fatal("unclassified or missing schema yielded a history part")
		}
	}
	refused()
	if _, err := s.db.Exec("DROP TABLE unclassified_history"); err != nil {
		t.Fatal(err)
	}
	if got := read(); got != withOptionalRow {
		t.Fatal("transient unknown schema changed logical classified history")
	}
	if _, err := s.db.Exec("DROP TABLE usage_samples"); err != nil {
		t.Fatal(err)
	}
	refused()
}

func TestTier1WriterHistoryPartRejectsOversizeAndDistinguishesValueTypes(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("CREATE TABLE fixture(id INTEGER PRIMARY KEY, v ANY) STRICT; INSERT INTO fixture VALUES(1,'a')"); err != nil {
		t.Fatal(err)
	}
	measure := func(b tier1HistoryBudget) ([32]byte, error) {
		h := sha256.New()
		err := hashTier1HistoryTable(ctx, tx, h, tier1HistoryTable{"fixture", "id"}, &b)
		return [32]byte(h.Sum(nil)), err
	}
	ok := tier1HistoryBudget{rows: 10, bytes: 1 << 22}
	if err := checkTier1HistoryTableKey(ctx, tx, tier1HistoryTable{"fixture", "v"}); !errors.Is(err, errTier1WriterHistoryPart) {
		t.Fatalf("non-primary projection key was accepted: %v", err)
	}
	textHash, err := measure(ok)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("UPDATE fixture SET v=CAST(v AS BLOB)"); err != nil {
		t.Fatal(err)
	}
	blobHash, err := measure(ok)
	if err != nil || textHash == blobHash {
		t.Fatalf("text and blob aliased: %v", err)
	}
	for _, b := range []tier1HistoryBudget{{rows: 0, bytes: ok.bytes}, {rows: ok.rows, bytes: 1}} {
		if _, err := measure(b); !errors.Is(err, errTier1WriterHistoryPart) {
			t.Fatalf("read exceeded budget: %v", err)
		}
	}
	if _, err := tx.Exec("UPDATE fixture SET v=zeroblob(?)", tier1HistoryPartMaxValueBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := measure(ok); !errors.Is(err, errTier1WriterHistoryPart) {
		t.Fatalf("an oversized storage value was read as valid: %v", err)
	}
}
