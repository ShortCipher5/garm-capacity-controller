package admission

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// Exercise the same path for all six owner routes after a separate real v33
// handle fences. The synthetic activation rows test claim/fence ordering, not
// real activation qualification, native identity or external restore fencing.
func TestActiveNativeClaimRefusesStalePreFenceAuthorization(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	const (
		pool  = "11111111-1111-4111-8111-111111111111"
		poolB = "66666666-6666-4666-8666-666666666666"
	)
	ledger, identity := filepath.Join(dir, "claim.db"), filepath.Join(dir, "claim.id")
	if err := InitializeActiveTier1SQLite(ctx, ledger, identity, tier1ActiveTestConfig(pool, poolB)); err != nil {
		t.Fatal(err)
	}
	initial, err := OpenActiveTier1UnactivatedSQLite(ctx, ledger, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer initial.Close()
	spec := Tier1ActivationSpec{
		Version: Tier1ActiveActivationVersion, LineageID: tier1ReadLineageFile(t, identity), ControllerID: "native-claim-fixture",
		WriterAuthorityID: strings.Repeat("1", 64), GatewayClientLeaf: strings.Repeat("2", 64),
		AllocatorClientLeaf: strings.Repeat("3", 64), OperatorClientLeaf: strings.Repeat("4", 64),
		QualificationID: strings.Repeat("5", 64),
		Owners: []Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: 1, DomainID: strings.Repeat("6", 64), PolicyDigest: strings.Repeat("7", 64),
			OwnerClientLeaf: strings.Repeat("8", 64), OwnerServerLeaf: strings.Repeat("9", 64),
		}},
		Scopes: []Tier1ScopePin{{
			GroupID: "fixture-group", RepositoryID: "fixture-repository", PoolID: pool, Host: "host-a",
			Authority: StockProviderAuthority{Controller: "native-claim-fixture", PoolID: pool, ProviderName: "fixture-provider", ClientFingerprint: strings.Repeat("a", 64)},
		}},
	}
	owner := NativeOwnerAuthority{leaf: spec.Owners[0].OwnerClientLeaf, expires: time.Now().Add(time.Hour)}
	if err := initial.transaction(ctx, func(tx *sql.Tx) error {
		return initial.requireCurrentTier1NativeClaim(tx, owner)
	}); !errors.Is(err, ErrTier1NotActivated) {
		t.Fatalf("unactivated handle accepted an owner: %v", err)
	}
	raw, hash, err := canonicalTier1ActivationPayload(spec)
	if err != nil || ValidateTier1ActivationSpec(spec) != nil {
		t.Fatalf("invalid test activation: %v", err)
	}
	if err := initial.transaction(ctx, func(tx *sql.Tx) error {
		now := time.Now().UTC()
		seq, err := nativeAuditSequence(tx, tier1ActiveActivationAudit, spec.QualificationID, now)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(`INSERT INTO tier1_active_activations VALUES(1,?,?,?,?,?,?,?)`,
			spec.LineageID, spec.WriterAuthorityID, spec.ControllerID, spec.QualificationID, raw, hash, seq); err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO tier1_writer_authority VALUES(1,1,?,'active',0,?,?)`,
			spec.WriterAuthorityID, seq, now.Format(time.RFC3339Nano))
		return err
	}); err != nil {
		t.Fatal(err)
	}

	open := func() *SQLiteStore {
		t.Helper()
		s, err := OpenActiveTier1WriterSQLite(ctx, ledger, identity, spec.WriterAuthorityID)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	claimant, operator := open(), open()
	_, earlier, err := claimant.LookupTier1Activation(ctx)
	if err != nil || earlier.Status != "active" {
		t.Fatalf("missing pre-fence read: %+v %v", earlier, err)
	}
	for _, c := range []struct {
		name  string
		owner NativeOwnerAuthority
		want  error
	}{
		{"owner", owner, nil},
		{"operator is not owner", NativeOwnerAuthority{leaf: spec.OperatorClientLeaf, expires: owner.expires}, ErrTier1WriterAuthority},
		{"expired enrolled owner", NativeOwnerAuthority{leaf: owner.leaf, expires: time.Now().Add(-time.Second)}, ErrTier1WriterAuthority},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := claimant.transaction(ctx, func(tx *sql.Tx) error {
				return claimant.requireCurrentTier1NativeClaim(tx, c.owner)
			})
			if !errors.Is(err, c.want) {
				t.Fatalf("owner check: %v, want %v", err, c.want)
			}
		})
	}
	state, _, _, err := operator.FenceActiveTier1Authority(ctx, Tier1WriterEnvelope{
		Generation: earlier.Generation, CallerFingerprint: spec.OperatorClientLeaf, Role: Tier1RoleOperator,
		OperationID: strings.Repeat("b", 64), RequestDigest: strings.Repeat("c", 64),
	}, "fixture operator fenced after earlier authentication")
	if err != nil || state.Status != "fenced" {
		t.Fatalf("operator fence failed: %+v %v", state, err)
	}
	count := func(table string) int {
		t.Helper()
		var n int
		if err := claimant.db.QueryRowContext(ctx, "SELECT COUNT(*) FROM "+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	auditBefore := count("audit")
	// Form-valid placeholders ensure refusal is the same-transaction writer
	// status, not a malformed argument, missing native envelope or inventory.
	permit := strings.Repeat("d", 32)
	digest, parent := strings.Repeat("e", 64), strings.Repeat("f", 64)
	for _, c := range []struct {
		name string
		call func() (any, error)
	}{
		{"parent", func() (any, error) { return claimant.ConsumeNativeExecution(ctx, owner, permit, digest) }},
		{"create", func() (any, error) { return claimant.ClaimNativeCreate(ctx, owner, permit, digest, parent) }},
		{"bootstrap", func() (any, error) { return claimant.ClaimNativeBootstrap(ctx, owner, permit, digest, parent) }},
		{"start", func() (any, error) { return claimant.ClaimNativeStart(ctx, owner, permit, digest, parent) }},
		{"stop", func() (any, error) {
			return claimant.ClaimNativeRetirement(ctx, owner, permit, digest, NativeRetireStop)
		}},
		{"delete", func() (any, error) {
			return claimant.ClaimNativeRetirement(ctx, owner, permit, digest, NativeRetireDelete)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			if claim, err := c.call(); !errors.Is(err, ErrTier1NotActivated) || !reflect.ValueOf(claim).IsZero() {
				t.Fatalf("expected no receipt after concurrent writer fence; got %v %v", claim, err)
			}
		})
	}
	if count("audit") != auditBefore || count("native_execution_consumptions") != 0 ||
		count("native_operation_intents") != 0 || count("native_bootstrap_intents") != 0 || count("native_retirement_claims") != 0 {
		t.Fatal("post-fence refusals made durable claim/audit changes")
	}
}
