//go:build linux

package admission_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
	"github.com/ShortCipher5/garm-capacity-controller/qualification/custodywitness"
)

type custodyProcessSetup struct {
	Role, DB, Identity, Domain string
	OfflineGrantFixture        bool
	Pins                       historyattestation.Pins
}

// TestGuardedCustodySignerChild is a test-binary-only endpoint. Its caller
// pins the one fixture store at startup; subsequent requests carry pins only.
// The signing key never crosses the process boundary or touches disk.
func TestGuardedCustodySignerChild(t *testing.T) {
	role := os.Getenv("GARM_TEST_CUSTODY_CHILD")
	if role == "" {
		t.Skip("run through TestGuardedCustodyAcrossProcesses")
	}
	in, out := json.NewDecoder(os.Stdin), json.NewEncoder(os.Stdout)
	in.DisallowUnknownFields()
	var setup custodyProcessSetup
	if err := in.Decode(&setup); err != nil || role != setup.Role || (setup.OfflineGrantFixture && role != historyattestation.Controller) {
		t.Fatal("invalid subprocess fixture setup:", err)
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Encode(pub); err != nil {
		t.Fatal(err)
	}
	for {
		var pins historyattestation.Pins
		if err := in.Decode(&pins); errors.Is(err, io.EOF) {
			return
		} else if err != nil {
			t.Fatal(err)
		}
		signed := historyattestation.Signed{}
		if pins.Scope == setup.Pins.Scope && pins.Lineage == setup.Pins.Lineage {
			ctx := context.Background()
			switch role {
			case historyattestation.Controller:
				export := admission.ExportGuardedControllerFixtureHistoryForTest
				if setup.OfflineGrantFixture {
					export = admission.ExportGuardedOfflineGrantHistoryForTest
				}
				signed, err = export(ctx, setup.DB, setup.Identity, setup.Domain, pins, key)
				if err != nil {
					t.Fatal("controller fixture export:", err)
				}
			case historyattestation.Owner:
				signed, err = custodywitness.ExportOwnerFixtureHistory(ctx, setup.DB, pins, key)
				if err != nil {
					t.Fatal("owner fixture export:", err)
				}
			default:
				t.Fatal("invalid signer fixture role")
			}
		}
		if err := out.Encode(signed); err != nil {
			t.Fatal(err)
		}
	}
}

func launchCustodySigner(t *testing.T, ctx context.Context, cfg custodyProcessSetup) custodywitness.Source {
	t.Helper()
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, binary, "-test.run=^TestGuardedCustodySignerChild$")
	cmd.Dir = filepath.Dir(cfg.DB)
	cmd.Env = []string{"GARM_TEST_CUSTODY_CHILD=" + cfg.Role, "GORACE=atexit_sleep_ms=0"}
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = in.Close()
		if err := cmd.Wait(); err != nil {
			t.Errorf("%s fixture signer exit: %v", cfg.Role, err)
		}
	})
	input, output := json.NewEncoder(in), json.NewDecoder(out)
	if err := input.Encode(cfg); err != nil {
		t.Fatal(err)
	}
	var pub ed25519.PublicKey
	if err := output.Decode(&pub); err != nil || len(pub) != ed25519.PublicKeySize {
		t.Fatal("invalid fixture signer public key:", err)
	}
	return custodywitness.Source{Lineage: cfg.Pins.Lineage, Key: pub, Read: func(ctx context.Context, p historyattestation.Pins) (historyattestation.Signed, error) {
		if err := ctx.Err(); err != nil {
			return historyattestation.Signed{}, err
		}
		if err := input.Encode(p); err != nil {
			return historyattestation.Signed{}, err
		}
		var s historyattestation.Signed
		err := output.Decode(&s)
		return s, err
	}}
}

func TestGuardedCustodyAcrossProcesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	ctl, ctlPath, identity, domain, scope := admission.GuardedHistoryFixtureForTest(t)
	private := func() string {
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	ownerPath := filepath.Join(private(), "owner.db")
	scopeHex := hex.EncodeToString(scope[:])
	var lineageBytes [32]byte
	if _, err := rand.Read(lineageBytes[:]); err != nil {
		t.Fatal(err)
	}
	ownerLineage := hex.EncodeToString(lineageBytes[:])
	createOwnerCustodyFixture(t, ownerPath, scopeHex, ownerLineage)
	pins := func(lineage string) historyattestation.Pins {
		b, err := hex.DecodeString(lineage)
		if err != nil || len(b) != 32 {
			t.Fatal("invalid lineage fixture:", err)
		}
		return historyattestation.Pins{Scope: scope, Lineage: [32]byte(b)}
	}
	cp, op := pins(ctl.RuntimeLineageFingerprint()), pins(ownerLineage)
	if err := ctl.Close(); err != nil {
		t.Fatal(err)
	}
	snapshot := func(path string) []byte {
		for _, suffix := range []string{"-wal", "-shm", "-journal"} {
			if _, err := os.Lstat(path + suffix); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("cannot snapshot %s with SQLite sidecar %s", path, suffix)
			}
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	oldC, oldO := snapshot(ctlPath), snapshot(ownerPath)
	c := launchCustodySigner(t, ctx, custodyProcessSetup{Role: historyattestation.Controller, DB: ctlPath, Identity: identity, Domain: domain, Pins: cp})
	o := launchCustodySigner(t, ctx, custodyProcessSetup{Role: historyattestation.Owner, DB: ownerPath, Pins: op})
	measure := func(t *testing.T) custodywitness.Pair {
		t.Helper()
		cPins, oPins := cp, op
		if _, err := rand.Read(cPins.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		oPins.Challenge = cPins.Challenge
		cs, ce := c.Read(ctx, cPins)
		osig, oe := o.Read(ctx, oPins)
		if err := errors.Join(ce, oe); err != nil {
			t.Fatal("fixture signer transport:", err)
		}
		p, err := custodywitness.VerifyAttestedPair(cs, osig, cPins, oPins, c.Key, o.Key)
		if err != nil {
			t.Fatal("signed process measurements must remain authentic even after fixture rollback:", err)
		}
		return p
	}
	// Only the parent ever receives the witness path; each child is pinned to
	// a different database directory. All processes deliberately use one UID.
	w := custodywitness.Witness{Directory: private(), Authority: sha256.Sum256([]byte("process-isolation fixture only")), Scope: scope}
	before := measure(t)
	if err := w.InitializeFresh(before); err != nil {
		t.Fatal(err)
	}
	ctl, err := admission.OpenRuntimeSQLite(ctlPath, identity)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ctl.BeginReconciliation(ctx); err != nil {
		t.Fatal(err)
	}
	if err := ctl.Close(); err != nil {
		t.Fatal(err)
	}
	appendOwnerFixtureAcceptance(t, ownerPath)
	newC, newO := snapshot(ctlPath), snapshot(ownerPath)
	tip := measure(t)
	if before.Controller == tip.Controller || before.Owner == tip.Owner {
		t.Fatal("both fixture databases must advance")
	}
	if err := w.Advance(before, tip); err != nil {
		t.Fatal(err)
	}
	restore := func(t *testing.T, path string, data []byte) {
		t.Helper()
		f, err := os.CreateTemp(filepath.Dir(path), "restore-")
		if err != nil {
			t.Fatal(err)
		}
		_, writeErr := f.Write(data)
		if err := errors.Join(writeErr, f.Close()); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(f.Name(), path); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name       string
		oldC, oldO bool
	}{
		{"current", false, false},
		{"controller rollback", true, false},
		{"owner rollback", false, true},
		{"joint rollback", true, true},
		{"restored current", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cBytes, oBytes, expected := newC, newO, tip
			if tc.oldC {
				cBytes, expected.Controller = oldC, before.Controller
			}
			if tc.oldO {
				oBytes, expected.Owner = oldO, before.Owner
			}
			restore(t, ctlPath, cBytes)
			restore(t, ownerPath, oBytes)
			if got := measure(t); got != expected {
				t.Fatalf("signer did not measure the database installed at the original path")
			}
			err := w.CheckStableCheckpoint(ctx, c, o)
			if tc.oldC || tc.oldO {
				if !errors.Is(err, custodywitness.ErrWitness) {
					t.Fatal("authentic stale export did not fail closed:", err)
				}
			} else if err != nil {
				t.Fatal("current pair did not pass checkpoint:", err)
			}
			if err := w.CheckExact(tip); err != nil {
				t.Fatal("fixture restore affected witness custody:", err)
			}
			if !bytes.Equal(cBytes, snapshot(ctlPath)) || !bytes.Equal(oBytes, snapshot(ownerPath)) {
				t.Fatal("signer altered a fixture or created a SQLite sidecar")
			}
		})
	}
	t.Run("missing controller observation", func(t *testing.T) {
		unavailable := c
		unavailable.Read = func(context.Context, historyattestation.Pins) (historyattestation.Signed, error) {
			return historyattestation.Signed{}, errors.New("fixture signer unavailable")
		}
		if err := w.CheckStableCheckpoint(ctx, unavailable, o); !errors.Is(err, custodywitness.ErrWitness) {
			t.Fatalf("missing role observation did not fail closed: %v", err)
		}
		if err := w.CheckExact(tip); err != nil {
			t.Fatalf("missing role observation changed witness: %v", err)
		}
	})
	t.Run("replacement process cannot use original key pin", func(t *testing.T) {
		replacement := launchCustodySigner(t, ctx, custodyProcessSetup{Role: historyattestation.Controller, DB: ctlPath, Identity: identity, Domain: domain, Pins: cp})
		if bytes.Equal(c.Key, replacement.Key) {
			t.Fatal("replacement fixture did not obtain a distinct key")
		}
		// Change transport only. The trusted caller's original key remains pinned.
		pinned := c
		pinned.Read = replacement.Read
		if err := w.CheckStableCheckpoint(ctx, pinned, o); !errors.Is(err, custodywitness.ErrWitness) {
			t.Fatalf("replacement signer did not fail against original pin: %v", err)
		}
		if err := w.CheckExact(tip); err != nil {
			t.Fatalf("replacement signer changed witness: %v", err)
		}
		if err := w.CheckStableCheckpoint(ctx, c, o); err != nil {
			t.Fatalf("original enrolled signers could not reestablish checkpoint: %v", err)
		}
	})

	t.Run("observer restart rejects old authentic signatures", func(t *testing.T) {
		pinsC, pinsO := cp, op
		if _, err := rand.Read(pinsC.Challenge[:]); err != nil {
			t.Fatal(err)
		}
		pinsO.Challenge = pinsC.Challenge
		cachedC, err := c.Read(ctx, pinsC)
		if err != nil {
			t.Fatal(err)
		}
		cachedO, err := o.Read(ctx, pinsO)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := custodywitness.VerifyAttestedPair(cachedC, cachedO, pinsC, pinsO, c.Key, o.Key); err != nil || got != tip {
			t.Fatalf("fixture did not capture an authentic current pair: %v", err)
		}
		// Reconstruct the stateless observer over its original retained witness.
		// It has no process-local challenge cache to carry across restart.
		reopened := custodywitness.Witness{Directory: w.Directory, Authority: w.Authority, Scope: w.Scope}
		oldC, oldO := c, o
		called := 0
		oldC.Read = func(context.Context, historyattestation.Pins) (historyattestation.Signed, error) {
			called++
			return cachedC, nil
		}
		oldO.Read = func(context.Context, historyattestation.Pins) (historyattestation.Signed, error) {
			called++
			return cachedO, nil
		}
		if err := reopened.CheckStableCheckpoint(ctx, oldC, oldO); !errors.Is(err, custodywitness.ErrWitness) || called != 2 {
			t.Fatalf("old signed observations were not rejected at signature verification (reads=%d): %v", called, err)
		}
		if err := reopened.CheckExact(tip); err != nil {
			t.Fatalf("old signatures changed retained witness: %v", err)
		}
		if err := reopened.CheckStableCheckpoint(ctx, c, o); err != nil {
			t.Fatalf("fresh role responses did not recover observation: %v", err)
		}
	})

}

// The parent test writes the exact retained schema-2 fixture data only. No
// journal API or guarded callback is imported and no native result is seeded.
const ownerCustodyFixtureSchema = `
PRAGMA application_id=1229936458;
PRAGMA user_version=2;
CREATE TABLE owner_epoch (
 id INTEGER PRIMARY KEY CHECK (id=1),
 lineage TEXT NOT NULL CHECK (length(lineage)=64),
 scope TEXT NOT NULL CHECK (length(scope)=64),
 epoch INTEGER NOT NULL CHECK (epoch IN (1,2))
) STRICT;
CREATE TABLE accepted_intent (
 request TEXT PRIMARY KEY CHECK (length(request)=64),
 digest TEXT NOT NULL CHECK (length(digest)=64),
 epoch INTEGER NOT NULL CHECK (epoch=1),
 dispatch_claimed INTEGER NOT NULL DEFAULT 0 CHECK (dispatch_claimed IN (0,1))
) STRICT;
CREATE TABLE terminal_witness (
 request TEXT PRIMARY KEY REFERENCES accepted_intent(request),
 evidence TEXT NOT NULL CHECK (length(evidence)=64)
) STRICT;
CREATE TRIGGER terminal_witness_immutable_update BEFORE UPDATE ON terminal_witness BEGIN SELECT RAISE(ABORT,'terminal witness immutable'); END;
CREATE TRIGGER terminal_witness_immutable_delete BEFORE DELETE ON terminal_witness BEGIN SELECT RAISE(ABORT,'terminal witness immutable'); END;`

func withOwnerCustodyFixture(t *testing.T, path string, write func(*sql.Tx) error) {
	t.Helper()
	loc := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_foreign_keys=on&_synchronous=FULL"}
	db, err := sql.Open("sqlite3", loc.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := db.Close(); err != nil {
			t.Fatal(err)
		}
	}()
	db.SetMaxOpenConns(1)
	tx, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if err := write(tx); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
}

func createOwnerCustodyFixture(t *testing.T, path, scope, lineage string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	withOwnerCustodyFixture(t, path, func(tx *sql.Tx) error {
		if _, err := tx.Exec(ownerCustodyFixtureSchema); err != nil {
			return err
		}
		_, err := tx.Exec("INSERT INTO owner_epoch VALUES(1,?,?,1)", lineage, scope)
		return err
	})
}

func appendOwnerFixtureAcceptance(t *testing.T, path string) {
	t.Helper()
	withOwnerCustodyFixture(t, path, func(tx *sql.Tx) error {
		_, err := tx.Exec("INSERT INTO accepted_intent(request,digest,epoch) VALUES(?,?,1)", strings.Repeat("a", 64), strings.Repeat("b", 64))
		return err
	})
}
