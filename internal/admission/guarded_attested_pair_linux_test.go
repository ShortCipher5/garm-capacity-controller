//go:build linux

package admission_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusownerjournal"
	"github.com/ShortCipher5/garm-capacity-controller/qualification/custodywitness"
)

func TestGuardedAttestedPairRejectsRealSQLiteRollback(t *testing.T) {
	ctx := context.Background()
	controller, controllerPath, identity, domain, scope := admission.GuardedHistoryFixtureForTest(t)
	private := func() string {
		t.Helper()
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	ownerPath := filepath.Join(private(), "owner.db")
	scopeHex := hex.EncodeToString(scope[:])
	owner, err := incusownerjournal.Initialize(ctx, ownerPath, scopeHex)
	if err != nil {
		t.Fatal(err)
	}
	lineage := owner.Lineage()
	decode := func(s string) [32]byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid fixture fingerprint")
		}
		return [32]byte(b)
	}
	cp := historyattestation.Pins{Scope: scope, Lineage: decode(controller.RuntimeLineageFingerprint())}
	op := historyattestation.Pins{Scope: scope, Lineage: decode(lineage)}
	cPub, cKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	oPub, oKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(s *admission.SQLiteStore, path string) (historyattestation.Signed, historyattestation.Signed) {
		t.Helper()
		if _, err := rand.Read(cp.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		op.Challenge = cp.Challenge
		c, err := s.ExportGuardedControllerHistory(ctx, domain, cp, cKey)
		if err != nil {
			t.Fatal("controller exporter:", err)
		}
		o, err := incusownerjournal.ExportHistory(ctx, path, op, oKey)
		if err != nil {
			t.Fatal("owner exporter:", err)
		}
		return c, o
	}
	observe := func(s *admission.SQLiteStore, path string) custodywitness.Pair {
		t.Helper()
		c, o := signed(s, path)
		p, err := custodywitness.VerifyAttestedPair(c, o, cp, op, cPub, oPub)
		if err != nil {
			t.Fatal("paired verifier:", err)
		}
		return p
	}
	initial := observe(controller, ownerPath)
	snapshot := func(path string) string {
		t.Helper()
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		dest := filepath.Join(private(), "prior.db")
		if err := os.WriteFile(dest, data, 0600); err != nil {
			t.Fatal(err)
		}
		return dest
	}
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	oldController, oldOwner := snapshot(controllerPath), snapshot(ownerPath)
	controller, err = admission.OpenRuntimeSQLite(controllerPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer controller.Close()
	owner, err = incusownerjournal.Open(ctx, ownerPath, scopeHex, lineage)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	// Advance by genuine cooperating writes, not a synthetic substituted head.
	if _, err := controller.BeginReconciliation(ctx); err != nil {
		t.Fatal(err)
	}
	intent := incusownerjournal.Intent{Epoch: 1, Request: strings.Repeat("a", 64), PayloadDigest: strings.Repeat("b", 64)}
	if err := owner.Accept(ctx, intent); err != nil {
		t.Fatal(err)
	}
	if err := owner.ClaimDispatch(ctx, intent); err != nil {
		t.Fatal(err)
	}
	tip := observe(controller, ownerPath)
	w := custodywitness.Witness{Directory: private(), Authority: sha256.Sum256([]byte("same-host disposable custodian fixture")), Scope: scope}
	if err := w.InitializeFresh(initial); err != nil {
		t.Fatal(err)
	}
	if err := w.Advance(initial, tip); err != nil {
		t.Fatal(err)
	}
	reopened := custodywitness.Witness{Directory: w.Directory, Authority: w.Authority, Scope: w.Scope}
	oldDB, err := admission.OpenRuntimeSQLite(oldController, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer oldDB.Close()
	for _, pair := range []custodywitness.Pair{
		observe(oldDB, ownerPath), observe(controller, oldOwner), observe(oldDB, oldOwner),
	} {
		if err := reopened.CheckExact(pair); err == nil {
			t.Fatal("fresh signatures for prior SQLite bytes bypassed witness")
		}
	}
	if err := reopened.CheckExact(observe(controller, ownerPath)); err != nil {
		t.Fatal("current pair no longer accepted:", err)
	}
	// Exercise the verifier-chosen two-round protocol with both real database
	// exporters, including a genuine old database on either side or both.
	for _, tc := range []struct {
		name   string
		store  *admission.SQLiteStore
		path   string
		wantOK bool
	}{
		{"current", controller, ownerPath, true},
		{"controller rollback", oldDB, ownerPath, false},
		{"owner rollback", controller, oldOwner, false},
		{"both rollback", oldDB, oldOwner, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cs := custodywitness.Source{Lineage: cp.Lineage, Key: cPub, Read: func(ctx context.Context, p historyattestation.Pins) (historyattestation.Signed, error) {
				return tc.store.ExportGuardedControllerHistory(ctx, domain, p, cKey)
			}}
			osrc := custodywitness.Source{Lineage: op.Lineage, Key: oPub, Read: func(ctx context.Context, p historyattestation.Pins) (historyattestation.Signed, error) {
				return incusownerjournal.ExportHistory(ctx, tc.path, p, oKey)
			}}
			err := reopened.CheckStableCheckpoint(ctx, cs, osrc)
			if (err == nil) != tc.wantOK {
				t.Fatalf("unexpected checkpoint result: %v", err)
			}
		})
	}
	c, o := signed(controller, ownerPath)
	stale := op
	stale.Challenge[0] ^= 1
	if _, err := custodywitness.VerifyAttestedPair(c, o, cp, stale, cPub, oPub); err == nil {
		t.Fatal("mismatched challenges accepted")
	}
	if _, err := custodywitness.VerifyAttestedPair(o, c, cp, op, cPub, oPub); err == nil {
		t.Fatal("role substitution accepted")
	}
	bad := op
	bad.Lineage[0] ^= 1
	if _, err := incusownerjournal.ExportHistory(ctx, ownerPath, bad, oKey); err == nil {
		t.Fatal("owner signed foreign lineage")
	}
}
