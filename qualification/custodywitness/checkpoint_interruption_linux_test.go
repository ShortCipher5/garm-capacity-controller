//go:build linux

package custodywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

// The exact signed pair is not a substitute for live custody. Leave both
// sources healthy and change only the independent store after the first pair
// has been accepted and the second owner takes its genuine measurement.
func TestStableCheckpointRefusesInterruptedCustody(t *testing.T) {
	for _, mode := range []string{"missing committed head", "pending publication"} {
		t.Run(mode, func(t *testing.T) {
			base := t.TempDir()
			dir := filepath.Join(base, "custody")
			if err := os.Mkdir(dir, 0700); err != nil {
				t.Fatal(err)
			}
			w := Witness{Directory: dir, Authority: [32]byte{1}, Scope: [32]byte{2}}
			pair := Pair{Controller: Cursor{3, [32]byte{3}}, Owner: Cursor{4, [32]byte{4}}}
			if err := w.InitializeFresh(pair); err != nil {
				t.Fatal(err)
			}
			head := filepath.Join(dir, headFile)
			backup := filepath.Join(base, "withdrawn")
			pending := filepath.Join(dir, nextFile)
			baseline, err := os.ReadFile(head)
			if err != nil {
				t.Fatal(err)
			}
			newPair := pair
			newPair.Controller = Cursor{5, [32]byte{5}}
			uncommitted, err := json.Marshal(record{Protocol: protocol, Authority: w.Authority, Scope: w.Scope, Head: newPair})
			if err != nil {
				t.Fatal(err)
			}

			calls := map[string]int{}
			var checkOwner historyattestation.Signed
			var checkPins historyattestation.Pins
			newSource := func(role string, lineage byte, cursor Cursor) Source {
				pub, key, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				return Source{Lineage: [32]byte{lineage}, Key: pub, Read: func(_ context.Context, pins historyattestation.Pins) (historyattestation.Signed, error) {
					calls[role]++
					sig, err := historyattestation.Sign(role, pins, historyattestation.Head{Generation: cursor.Generation, Digest: cursor.Digest}, key)
					if err != nil {
						t.Fatal(err)
					}
					if role == historyattestation.Owner && calls[role] == 2 {
						checkOwner, checkPins = sig, pins
						switch mode {
						case "missing committed head":
							err = os.Rename(head, backup)
						case "pending publication":
							err = os.WriteFile(pending, uncommitted, 0600)
						}
						if err != nil {
							t.Fatal(err)
						}
					}
					return sig, nil
				}}
			}
			ctx := context.Background()
			c := newSource(historyattestation.Controller, 6, pair.Controller)
			o := newSource(historyattestation.Owner, 7, pair.Owner)
			if err := w.CheckStableCheckpoint(ctx, c, o); !errors.Is(err, ErrWitness) {
				t.Fatalf("authentic pair passed without independent custody: %v", err)
			}
			if calls[historyattestation.Controller] != 2 || calls[historyattestation.Owner] != 2 {
				t.Fatalf("refusal did not occur at final custody check: %v", calls)
			}
			if got, err := checkOwner.Verify(historyattestation.Owner, checkPins, o.Key); err != nil ||
				got.Digest != pair.Owner.Digest || got.Generation != pair.Owner.Generation {
				t.Fatalf("second response must be independently authentic: %v", err)
			}
			assertBytes := func(path string, want []byte) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("failed check modified custody fixture: %v", err)
				}
			}
			if mode == "missing committed head" {
				if _, err := os.Lstat(head); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("failed check restored missing custody: %v", err)
				}
				assertBytes(backup, baseline)
			} else {
				assertBytes(head, baseline)
				assertBytes(pending, uncommitted)
			}
		})
	}
}
