package admission_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/qualification/custodywitness"
)

func TestGuardedCustodyBlocksGrantAfterRestore(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	f := admission.GuardedGrantCustodyFixtureForTest(t)
	private := func() string {
		t.Helper()
		d := t.TempDir()
		if err := os.Chmod(d, 0700); err != nil {
			t.Fatal(err)
		}
		return d
	}
	ownerPath := filepath.Join(private(), "owner.db")
	var ownerLineage [32]byte
	if _, err := rand.Read(ownerLineage[:]); err != nil {
		t.Fatal(err)
	}
	createOwnerCustodyFixture(t, ownerPath, hex.EncodeToString(f.Scope[:]), hex.EncodeToString(ownerLineage[:]))
	cp, op := historyattestation.Pins{Scope: f.Scope, Lineage: f.Lineage}, historyattestation.Pins{Scope: f.Scope, Lineage: ownerLineage}
	c := launchCustodySigner(t, ctx, custodyProcessSetup{Role: historyattestation.Controller, DB: f.Path, Identity: f.Identity, Domain: f.Domain, OfflineGrantFixture: true, Pins: cp})
	o := launchCustodySigner(t, ctx, custodyProcessSetup{Role: historyattestation.Owner, DB: ownerPath, Pins: op})
	w := custodywitness.Witness{Directory: filepath.Join(private(), "custody"), Authority: sha256.Sum256([]byte("only the parent holds this disposable custody directory")), Scope: f.Scope}
	if err := os.Mkdir(w.Directory, 0700); err != nil {
		t.Fatal(err)
	}
	snapshot := func(path string) []byte {
		t.Helper()
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !os.IsNotExist(err) {
				t.Fatalf("not a closed fixture: %s %v", suffix, err)
			}
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	measure := func(t *testing.T) custodywitness.Pair {
		t.Helper()
		p, q := cp, op
		if _, err := rand.Read(p.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		q.Challenge = p.Challenge
		cs, ce := c.Read(ctx, p)
		osig, oe := o.Read(ctx, q)
		if err := errors.Join(ce, oe); err != nil {
			t.Fatal(err)
		}
		pair, err := custodywitness.VerifyAttestedPair(cs, osig, p, q, c.Key, o.Key)
		if err != nil {
			t.Fatal("current or restored bytes must still be genuinely signed", err)
		}
		return pair
	}
	oldC, oldO := snapshot(f.Path), snapshot(ownerPath)
	before := measure(t)
	if err := w.InitializeFresh(before); err != nil {
		t.Fatal(err)
	}

	var opens int
	// This is intentionally only in the test. The real grant callback opens
	// exactly the same SQLite path measured by the controller signer, after
	// the paired independent witness has accepted. It is not an installed
	// atomic restore/write fence.
	attempt := func() (admission.GuardedCreateDispatchGrant, error) {
		if err := w.CheckStableCheckpoint(ctx, c, o); err != nil {
			return admission.GuardedCreateDispatchGrant{}, err
		}
		opens++
		return f.Commit(ctx)
	}
	expectBlocked := func(t *testing.T, wantOpens int) {
		t.Helper()
		cs, osig := snapshot(f.Path), snapshot(ownerPath)
		grant, err := attempt()
		if !errors.Is(err, custodywitness.ErrWitness) || grant != (admission.GuardedCreateDispatchGrant{}) || opens != wantOpens {
			t.Fatalf("witness refusal did not stop before opening the grant writer: opens=%d outcome=%+v err=%v", opens, grant, err)
		}
		if !bytes.Equal(cs, snapshot(f.Path)) || !bytes.Equal(osig, snapshot(ownerPath)) {
			t.Fatal("refused attempt changed fixture bytes or left sidecars")
		}
	}
	t.Run("real custody outage prevents first grant", func(t *testing.T) {
		held := w.Directory + ".unavailable"
		if err := os.Rename(w.Directory, held); err != nil {
			t.Fatal(err)
		}
		defer func() {
			if err := os.Rename(held, w.Directory); err != nil {
				t.Fatal(err)
			}
		}()
		expectBlocked(t, 0)
	})
	grant, err := attempt()
	if err != nil || grant.Request.ClaimID == "" || grant.Request.OwnerScope != hex.EncodeToString(f.Scope[:]) || opens != 1 {
		t.Fatalf("one authentic exact grant not observed on the witnessed current copy: opens=%d err=%v", opens, err)
	}
	// The owner history is an exact fixture acceptance only, not a native
	// operation, completion or terminal receipt.
	appendOwnerFixtureAcceptance(t, ownerPath)
	newC, newO := snapshot(f.Path), snapshot(ownerPath)
	after := measure(t)
	if after.Controller.Generation != before.Controller.Generation+2 || after.Controller.Digest == before.Controller.Digest ||
		after.Owner.Generation != before.Owner.Generation+1 || after.Owner.Digest == before.Owner.Digest {
		t.Fatal("both corresponding histories did not observe their actual appended records")
	}
	if err := w.Advance(before, after); err != nil {
		t.Fatal(err)
	}
	replace := func(t *testing.T, path string, raw []byte) {
		t.Helper()
		f, err := os.CreateTemp(filepath.Dir(path), "restore-")
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(raw)
		if err := errors.Join(err, f.Close()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(f.Name(), path); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name string
		c, o bool
	}{
		{"controller-only restored", true, false},
		{"owner-only restored", false, true},
		{"both restored", true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cr, or := newC, newO
			want := after
			if tc.c {
				cr, want.Controller = oldC, before.Controller
			}
			if tc.o {
				or, want.Owner = oldO, before.Owner
			}
			replace(t, f.Path, cr)
			replace(t, ownerPath, or)
			if got := measure(t); got != want {
				t.Fatal("signers did not measure the exact histories at the original paths")
			}
			expectBlocked(t, 1)
			if err := w.CheckExact(after); err != nil {
				t.Fatal("failed attempt changed independent custody", err)
			}
		})
	}
	replace(t, f.Path, newC)
	replace(t, ownerPath, newO)
	if err := w.CheckStableCheckpoint(ctx, c, o); err != nil || opens != 1 {
		t.Fatal("current checkpoint could not be re-observed; no second grant attempted", err)
	}
}
