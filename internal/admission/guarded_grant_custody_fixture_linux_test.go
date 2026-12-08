package admission

import (
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedGrantCustodyFixture is never included in a service binary. The
// callback owns one exact disposable controller copy; no caller chooses an
// external ledger, provider, authority, claim, operation or result.
type GuardedGrantCustodyFixture struct {
	Path, Identity, Domain string
	Scope, Lineage         [32]byte
	Commit                 func(context.Context) (GuardedCreateDispatchGrant, error)
}

func GuardedGrantCustodyFixtureForTest(t *testing.T) GuardedGrantCustodyFixture {
	t.Helper()
	ctx := t.Context()
	f := nativeExecutionFixture(t)
	path := filepath.Join(sqliteBackupDir(t), "controller.db")
	identity := filepath.Join(sqliteBackupDir(t), "controller.identity")
	var lineage, kind string
	if err := f.store.db.QueryRowContext(ctx, "SELECT lineage_id,runtime_kind FROM ledger_lineage WHERE id=1").Scan(&lineage, &kind); err != nil || kind != "offline" || !bindingFingerprint(lineage) {
		t.Fatalf("disposable stock fixture has unexpected lineage or kind: %s %v", kind, err)
	}
	if err := os.WriteFile(identity, []byte(lineage+"\n"), 0600); err != nil {
		t.Fatal(err)
	}
	d := f.observation.Record()
	scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{"native-owner-create-dispatch/v1", d.DomainID, d.NativeServerKey, d.NativeOrigin, d.NativeScope, d.PolicyDigest, d.OwnerServerLeaf}, "\x00")))
	asPin := func(s string) [32]byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatalf("bad fixture pin: %v", err)
		}
		return [32]byte(b)
	}
	p, b := stockPlan(t, f.store, "guarded-custody")
	var in GuardedCreateDispatchRequest
	captured := false
	_, err := f.store.ExecuteStockProviderDispatch(ctx, p, b, stockAuthority(), stockDigest(), func(ctx context.Context, permit DispatchPermit) (DispatchReceipt, error) {
		_, digest := nativeEnvelope(t, f, permit)
		parent, err := f.store.ConsumeNativeExecution(ctx, f.owner, permit.ID(), digest)
		if err != nil {
			return DispatchReceipt{}, err
		}
		claim, err := f.store.ClaimNativeCreate(ctx, f.owner, permit.ID(), digest, parent.ClaimID)
		if err != nil {
			return DispatchReceipt{}, err
		}
		in = GuardedCreateDispatchRequest{ClaimID: claim.ID, PermitID: claim.PermitID, RequestDigest: claim.RequestDigest, OwnerScope: scope}
		// Capture just the real committed intent, while it is still available
		// to the callback. No transaction holds a native or provider response.
		if err := copyGuardedGrantFixture(ctx, f.store.db, path); err != nil {
			t.Fatal(err)
		}
		captured = true
		return DispatchReceipt{}, errors.New("fixture ends without executing any provider operation")
	})
	if !captured || !errors.Is(err, ErrDispatchUnknown) {
		t.Fatal("original disposable dispatch did not retain uncertainty", captured, err)
	}
	commit := func(ctx context.Context) (GuardedCreateDispatchGrant, error) {
		store, err := OpenSQLite(path, Config{})
		if err != nil {
			return GuardedCreateDispatchGrant{}, err
		}
		out, err := store.CommitGuardedCreateDispatch(ctx, f.owner, in)
		return out, errors.Join(err, store.Close())
	}
	return GuardedGrantCustodyFixture{Path: path, Identity: identity, Domain: d.DomainID, Scope: asPin(scope),
		Lineage: asPin((&SQLiteStore{runtimeID: lineage}).RuntimeLineageFingerprint()), Commit: commit}
}

func copyGuardedGrantFixture(ctx context.Context, src *sql.DB, path string) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	loc := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_synchronous=FULL"}
	db, err := sql.Open("sqlite3", loc.String())
	if err != nil {
		return err
	}
	defer db.Close()
	db.SetMaxOpenConns(1)
	if err := sqliteOnlineCopy(ctx, src, db); err != nil {
		return err
	}
	var mode string
	if err := db.QueryRowContext(ctx, "PRAGMA journal_mode=DELETE").Scan(&mode); err != nil || mode != "delete" {
		return errors.New("unable to close the disposable controller snapshot without sidecars")
	}
	return db.Close()
}
