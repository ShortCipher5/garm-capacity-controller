//go:build linux

package admission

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
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/qualification/custodywitness"
)

func TestGuardedHistoryAuthenticatesRuntimeAndDetectsRestoredLedger(t *testing.T) {
	ctx := context.Background()
	path, identity := runtimeFixture(t)
	s, err := OpenRuntimeSQLite(path, identity)
	if err != nil {
		t.Fatal(err)
	}
	f := nativeExecutionFixtureOnStore(t, fixture(time.Now()), s)
	d := f.observation.Record()
	scope := nativeidentity.Fingerprint([]byte(strings.Join([]string{
		"native-owner-create-dispatch/v1", d.DomainID, d.NativeServerKey, d.NativeOrigin, d.NativeScope, d.PolicyDigest, d.OwnerServerLeaf,
	}, "\x00")))
	pins := historyattestation.Pins{Challenge: sha256.Sum256([]byte("fixture verifier first request"))}
	copy(pins.Scope[:], mustDecodeHistoryPin(t, scope))
	copy(pins.Lineage[:], mustDecodeHistoryPin(t, s.RuntimeLineageFingerprint()))
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	check := func(s *SQLiteStore, p historyattestation.Pins) (historyattestation.Signed, custodywitness.Cursor) {
		t.Helper()
		signed, err := s.ExportGuardedControllerHistory(ctx, d.DomainID, p, key)
		if err != nil {
			t.Fatal(err)
		}
		head, err := signed.Verify(historyattestation.Controller, p, pub)
		if err != nil {
			t.Fatal(err)
		}
		return signed, custodywitness.Cursor{Generation: head.Generation, Digest: head.Digest}
	}
	first, old := check(s, pins)
	bad := pins
	bad.Scope[0] ^= 1
	if _, err := s.ExportGuardedControllerHistory(ctx, d.DomainID, bad, key); err == nil {
		t.Fatal("signed substituted scope")
	}
	bad = pins
	bad.Lineage[0] ^= 1
	if _, err := s.ExportGuardedControllerHistory(ctx, d.DomainID, bad, key); err == nil {
		t.Fatal("signed substituted lineage")
	}
	if _, err := first.Verify(historyattestation.Owner, pins, pub); err == nil {
		t.Fatal("controller observation verified as owner")
	}
	first.Digest[0] ^= 1
	if _, err := first.Verify(historyattestation.Controller, pins, pub); err == nil {
		t.Fatal("modified digest verified")
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	backup, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s, err = OpenRuntimeSQLite(path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if _, err := s.db.Exec("PRAGMA wal_autocheckpoint=0"); err != nil {
		t.Fatal(err)
	}
	// Runtime stock grants intentionally require offline qualification. Use a
	// genuine runtime audit transaction without bypassing that existing guard.
	if _, err := s.BeginReconciliation(ctx); err != nil {
		t.Fatal(err)
	}
	secondPins := pins
	secondPins.Challenge = sha256.Sum256([]byte("fixture verifier second request"))
	second, fresh := check(s, secondPins)
	if fresh.Generation <= old.Generation || fresh.Digest == old.Digest {
		t.Fatal("logical SQLite history did not advance")
	}
	if _, err := second.Verify(historyattestation.Controller, pins, pub); err == nil {
		t.Fatal("signed response replayed on a different challenge")
	}
	_, copied := check(s, pins)
	if copied != fresh {
		t.Fatal("verifier challenge changed the durable history cursor")
	}

	owner := custodywitness.Cursor{Generation: 1, Digest: sha256.Sum256([]byte("fixture unchanged owner export"))}
	w := custodywitness.Witness{Directory: sqliteBackupDir(t), Authority: sha256.Sum256([]byte("fixture third authority")), Scope: pins.Scope}
	base := custodywitness.Pair{Controller: old, Owner: owner}
	tip := custodywitness.Pair{Controller: fresh, Owner: owner}
	if err := w.InitializeFresh(base); err != nil {
		t.Fatal(err)
	}
	if err := w.Advance(base, tip); err != nil {
		t.Fatal(err)
	}
	restored := filepath.Join(sqliteBackupDir(t), "raw-older-active.db")
	if err := os.WriteFile(restored, backup, 0600); err != nil {
		t.Fatal(err)
	}
	oldDB, err := OpenRuntimeSQLite(restored, identity)
	if err != nil {
		t.Fatal("fixture did not reopen same-lineage historical active data", err)
	}
	defer oldDB.Close()
	_, regressed := check(oldDB, secondPins)
	if regressed != old || w.CheckExact(custodywitness.Pair{Controller: regressed, Owner: owner}) == nil || w.CheckExact(tip) != nil {
		t.Fatal("same-lineage controller rollback was not distinguished")
	}
}

func mustDecodeHistoryPin(t *testing.T, v string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(v)
	if err != nil || len(raw) != 32 {
		t.Fatal("invalid fixture pin")
	}
	return raw
}
