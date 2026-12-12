//go:build linux

package custodywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

func TestCheckStableCheckpoint(t *testing.T) {
	for _, mode := range []string{"ok", "replay", "same-generation-change", "advanced-owner", "missing", "pending", "head-removed-during-read", "publication-interrupted-during-read", "witness-advanced", "cancel", "source-error", "same-key", "same-lineage"} {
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
			headPath, pendingPath := filepath.Join(dir, headFile), filepath.Join(dir, nextFile)
			withdrawnPath := filepath.Join(dir, "withdrawn")
			interrupted := []byte("interrupted")
			var initial []byte
			switch mode {
			case "pending":
				if err := os.WriteFile(pendingPath, interrupted, 0600); err != nil {
					t.Fatal(err)
				}
			case "head-removed-during-read", "publication-interrupted-during-read":
				var err error
				initial, err = os.ReadFile(headPath)
				if err != nil {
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
						}
					}
					s, err := historyattestation.Sign(role, p, historyattestation.Head{Generation: head.Generation, Digest: head.Digest}, priv)
					if err != nil {
						return s, err
					}
					if n == 2 && role == historyattestation.Owner {
						// Return the authentic second-round response after losing custody.
						switch mode {
						case "head-removed-during-read":
							if err := os.Rename(headPath, withdrawnPath); err != nil {
								t.Fatal(err)
							}
						case "publication-interrupted-during-read":
							if err := os.WriteFile(pendingPath, interrupted, 0600); err != nil {
								t.Fatal(err)
							}
						}
					}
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
			}
			assertContents := func(path string, want []byte) {
				t.Helper()
				got, err := os.ReadFile(path)
				if err != nil || !bytes.Equal(got, want) {
					t.Fatalf("checkpoint read changed retained bytes: %v", err)
				}
			}
			switch mode {
			case "head-removed-during-read", "publication-interrupted-during-read":
				if !reflect.DeepEqual(order, []string{"controller", "owner", "controller", "owner"}) {
					t.Fatalf("expected a refusal after both read rounds, got %v", order)
				}
				if mode == "head-removed-during-read" {
					if _, err := os.Lstat(headPath); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("read restored the withdrawn head: %v", err)
					}
					assertContents(withdrawnPath, initial)
				} else {
					assertContents(headPath, initial)
					assertContents(pendingPath, interrupted)
				}
				return
			case "missing":
				if _, err := os.Stat(headPath); !os.IsNotExist(err) {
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
