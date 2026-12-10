//go:build linux

package custodywitness

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

func TestCheckStableCheckpoint(t *testing.T) {
	for _, mode := range []string{"ok", "replay", "same-generation-change", "advanced-owner", "missing", "pending", "witness-advanced", "cancel", "source-error", "same-key", "same-lineage", "head-lost-final-read", "pending-blocks-final-check"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			w := Witness{Directory: dir, Authority: [32]byte{1}, Scope: [32]byte{2}}
			want := Pair{Controller: Cursor{3, [32]byte{3}}, Owner: Cursor{4, [32]byte{4}}}
			next := want
			next.Owner = Cursor{5, [32]byte{5}}
			if mode != "missing" {
				if err := w.InitializeFresh(want); err != nil {
					t.Fatal(err)
				}
			}
			if mode == "pending" {
				if err := os.WriteFile(dir+"/"+nextFile, []byte("interrupted"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var order []string
			var challenge [][32]byte
			newSource := func(role string, lineage byte, head Cursor) Source {
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				if err != nil {
					t.Fatal(err)
				}
				var first historyattestation.Signed
				n := 0
				return Source{Lineage: [32]byte{lineage}, Key: pub, Read: func(ctx context.Context, p historyattestation.Pins) (historyattestation.Signed, error) {
					n++
					order = append(order, role)
					challenge = append(challenge, p.Challenge)
					if n == 2 && role == historyattestation.Owner {
						switch mode {
						case "replay":
							return first, nil
						case "same-generation-change":
							head.Digest[0] ^= 8
						case "advanced-owner":
							head = next.Owner
						case "witness-advanced":
							if err := w.Advance(want, next); err != nil {
								t.Fatal(err)
							}
						case "cancel":
							cancel()
						case "source-error":
							return historyattestation.Signed{}, errors.New("source offline")

						case "head-lost-final-read":
							// #912: the retained checkpoint disappears during the
							// final read round. The checker must refuse after two
							// ordered read rounds and never repair the enrollment.
							if err := os.Remove(dir + "/" + headFile); err != nil {
								t.Fatal(err)
							}
						case "pending-blocks-final-check":
							// #912: publication was interrupted during the final
							// read (pending never promoted). The checker must
							// refuse and leave both files untouched.
							if err := os.WriteFile(dir+"/"+nextFile, []byte("interrupted publication"), 0o600); err != nil {
								t.Fatal(err)
							}
						}
					}
					s, err := historyattestation.Sign(role, p, historyattestation.Head{Generation: head.Generation, Digest: head.Digest}, priv)
					if n == 1 {
						first = s
					}
					return s, err
				}}
			}
			c, o := newSource(historyattestation.Controller, 5, want.Controller), newSource(historyattestation.Owner, 6, want.Owner)
			if mode == "same-key" {
				o.Key = c.Key
			}
			if mode == "same-lineage" {
				o.Lineage = c.Lineage
			}
			err := w.CheckStableCheckpoint(ctx, c, o)
			if (mode == "ok") != (err == nil) {
				t.Fatalf("unexpected error: %v", err)
			}
			switch mode {
			case "ok":
				if !reflect.DeepEqual(order, []string{"controller", "owner", "controller", "owner"}) || challenge[0] != challenge[1] || challenge[2] != challenge[3] || challenge[0] == challenge[2] {
					t.Fatal("incorrect read order or challenge reuse")
				}
			case "missing", "pending", "same-key", "same-lineage":
				if len(order) != 0 {
					t.Fatal("read contacted before custody validation")
				}
			case "head-lost-final-read", "pending-blocks-final-check":
				// #912: refusal only after two ordered read rounds, and the
				// reader never repairs or mutates the retained bytes.
				if !reflect.DeepEqual(order, []string{"controller", "owner", "controller", "owner"}) {
					t.Fatalf("unexpected read order: %v", order)
				}
				if err == nil {
					t.Fatal("expected refusal after the interrupted final read")
				}
			}
			if mode == "head-lost-final-read" {
				if _, statErr := os.Stat(dir + "/" + headFile); !os.IsNotExist(statErr) {
					t.Fatal("reader repaired a lost enrollment")
				}
				return
			}
			if mode == "pending-blocks-final-check" {
				raw, readErr := os.ReadFile(dir + "/" + headFile)
				if readErr != nil {
					t.Fatal(readErr)
				}
				var retained record
				if json.Unmarshal(raw, &retained) != nil || retained.Head != want {
					t.Fatal("reader mutated the retained head")
				}
				if _, statErr := os.Stat(dir + "/" + nextFile); statErr != nil {
					t.Fatal("reader repaired the interrupted publication")
				}
				return
			}
			if mode == "missing" {
				if _, err := os.Stat(dir + "/" + headFile); !os.IsNotExist(err) {
					t.Fatal("missing enrollment was repaired")
				}
				return
			}
			if mode != "pending" {
				after := want
				if mode == "witness-advanced" {
					after = next
				}
				if err := w.CheckExact(after); err != nil {
					t.Fatal("unexpected enrollment mutation:", err)
				}
			}
		})
	}
}
