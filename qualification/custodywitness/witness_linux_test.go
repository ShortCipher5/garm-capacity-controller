//go:build linux

package custodywitness

import (
	"crypto/sha256"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func fresh(t *testing.T) Witness {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "witness")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return Witness{Directory: dir, Authority: sha256.Sum256([]byte("independent qualification authority")), Scope: sha256.Sum256([]byte("this controller and owner enrollment"))}
}

func digest(v string) [32]byte { return sha256.Sum256([]byte(v)) }

type exportedState struct {
	Generation uint64
	Head       string
}

func snapshot(t *testing.T, generation uint64, state string) []byte {
	t.Helper()
	raw, err := json.Marshal(exportedState{Generation: generation, Head: state})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func checkpoint(t *testing.T, path string, state []byte) {
	t.Helper()
	if err := os.WriteFile(path, state, 0600); err != nil {
		t.Fatal(err)
	}
}

func cursor(t *testing.T, path string) Cursor {
	t.Helper()
	raw, err := os.ReadFile(path)
	var state exportedState
	if err != nil || json.Unmarshal(raw, &state) != nil {
		t.Fatalf("invalid fixture export: %v", err)
	}
	return Cursor{Generation: state.Generation, Digest: sha256.Sum256(raw)}
}

func TestRejectsRollbackOfEitherOrBothStoresAfterReopen(t *testing.T) {
	w := fresh(t)
	controller, owner := filepath.Join(t.TempDir(), "controller.json"), filepath.Join(t.TempDir(), "owner.json")
	cOld, cNew := snapshot(t, 41, "controller enrollment"), snapshot(t, 42, "controller issued one grant")
	oOld, oNew := snapshot(t, 9, "owner enrollment"), snapshot(t, 10, "owner journal dispatched")
	observe := func() Pair { return Pair{Controller: cursor(t, controller), Owner: cursor(t, owner)} }
	checkpoint(t, controller, cOld)
	checkpoint(t, owner, oOld)
	initial := observe()
	if err := w.InitializeFresh(initial); err != nil {
		t.Fatal(err)
	}
	checkpoint(t, controller, cNew)
	checkpoint(t, owner, oNew)
	current := observe()
	if err := w.Advance(initial, current); err != nil {
		t.Fatal(err)
	}

	// No open process, lock or cached receipt can satisfy these reads.
	for _, tc := range []struct {
		name string
		c, o []byte
		ok   bool
	}{
		{"both exact", cNew, oNew, true},
		{"controller restored", cOld, oNew, false},
		{"owner restored", cNew, oOld, false},
		{"both restored", cOld, oOld, false},
		{"controller same generation wrong head", snapshot(t, 42, "wrong head"), oNew, false},
		{"owner same generation wrong head", cNew, snapshot(t, 10, "wrong head"), false},
		{"unregistered future head", snapshot(t, 43, "not recorded"), oNew, false},
		{"both exact again", cNew, oNew, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkpoint(t, controller, tc.c)
			checkpoint(t, owner, tc.o)
			reopened := Witness{Directory: w.Directory, Authority: w.Authority, Scope: w.Scope}
			if err := reopened.CheckExact(observe()); (err == nil) != tc.ok {
				t.Fatalf("CheckExact result %v, expected success %v", err, tc.ok)
			}
			if !tc.ok && reopened.Advance(observe(), Pair{Controller: Cursor{44, digest("next c")}, Owner: Cursor{12, digest("next o")}}) == nil {
				t.Fatal("accepted a nonexact prior head as an advancement baseline")
			}
		})
	}
	if w.InitializeFresh(initial) == nil || w.Advance(current, initial) == nil {
		t.Fatal("accepted reinitialization or lowering by an authorized caller")
	}
	if err := w.CheckExact(current); err != nil {
		t.Fatal("negative checks changed the retained head", err)
	}
}

func TestRefusesMissingInterruptedWrongScopeOrInsecureCustody(t *testing.T) {
	p := Pair{Controller: Cursor{1, digest("c")}, Owner: Cursor{1, digest("o")}}
	for _, tc := range []string{"missing", "pending", "wrong scope", "wrong authority", "symlink record", "linked record", "oversized", "noncanonical", "permissive dir"} {
		t.Run(tc, func(t *testing.T) {
			w := fresh(t)
			if tc != "missing" {
				if err := w.InitializeFresh(p); err != nil {
					t.Fatal(err)
				}
			}
			dir := w.Directory
			bad := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			switch tc {
			case "pending":
				bad(os.WriteFile(filepath.Join(dir, nextFile), []byte("partial publication"), 0600))
			case "wrong scope":
				w.Scope = digest("wrong scope")
			case "wrong authority":
				w.Authority = digest("wrong witness authority")
			case "symlink record":
				dst := filepath.Join(dir, "other.json")
				bad(os.Rename(filepath.Join(dir, headFile), dst))
				bad(os.Symlink(dst, filepath.Join(dir, headFile)))
			case "linked record":
				bad(os.Link(filepath.Join(dir, headFile), filepath.Join(dir, "other.json")))
			case "oversized":
				bad(os.WriteFile(filepath.Join(dir, headFile), make([]byte, maxBytes+1), 0600))
			case "noncanonical":
				raw, err := os.ReadFile(filepath.Join(dir, headFile))
				bad(err)
				bad(os.WriteFile(filepath.Join(dir, headFile), append(raw, '\n'), 0600))
			case "permissive dir":
				bad(os.Chmod(dir, 0750))
			}
			if w.CheckExact(p) == nil || w.Advance(p, Pair{Controller: Cursor{2, digest("next c")}, Owner: p.Owner}) == nil {
				t.Fatal("unavailable or untrusted witness accepted")
			}
		})
	}
}

func TestCompetingAdvancesCannotBothAdvance(t *testing.T) {
	w := fresh(t)
	p := Pair{Controller: Cursor{1, digest("c")}, Owner: Cursor{1, digest("o")}}
	a, b := Pair{Controller: Cursor{2, digest("a")}, Owner: p.Owner}, Pair{Controller: Cursor{2, digest("b")}, Owner: p.Owner}
	if err := w.InitializeFresh(p); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	out := make(chan Pair, 2)
	for _, next := range []Pair{a, b} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if w.Advance(p, next) == nil {
				out <- next
			}
		}()
	}
	wg.Wait()
	close(out)
	if len(out) != 1 {
		t.Fatalf("expected exactly one persisted advance, got %d", len(out))
	}
	if err := w.CheckExact(<-out); err != nil {
		t.Fatal(err)
	}
}
