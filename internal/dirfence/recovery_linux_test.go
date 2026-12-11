//go:build linux

package dirfence

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestOriginalPromotionAcrossEveryCommitCut(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	first := testAllocation(h("a"), h("f"), h("c"), h("1"), h("2"), "55555555-5555-4555-8555-555555555555", 20, 82)
	second := testAllocation(h("b"), h("e"), h("9"), h("4"), h("5"), "66666666-6666-4666-8666-666666666666", 21, 83)
	scope := ScopeKey(first)
	previous := GenerationRecord{ScopeKey: scope, Epoch: 1, AllocationSHA256: first.Digest(), Allocation: first, Head: writeranchor.Head{Epoch: 1, CheckpointSHA256: CheckpointDigest(scope, 1, first.Digest(), "")}}
	next := GenerationRecord{ScopeKey: scope, Epoch: 2, AllocationSHA256: second.Digest(), PreviousAllocationSHA: first.Digest(), Allocation: second, Head: writeranchor.Head{Epoch: 2, CheckpointSHA256: CheckpointDigest(scope, 2, second.Digest(), first.Digest())}}
	advance := writeranchor.Advance{RequestID: CheckpointDigest("promote-request/"+scope, 2, second.Digest(), first.Digest()), Previous: previous.Head, Next: next.Head}
	for cut, name := range []string{"proposal", "journal-prepared", "both-prepared", "journal-committed", "both-committed", "restored-independent-store"} {
		t.Run(name, func(t *testing.T) {
			ctx := t.Context()
			state := t.TempDir()
			if err := os.Chmod(state, 0700); err != nil {
				t.Fatal(err)
			}
			dir, err := openStateDir(state)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			stores := make([]*writeranchor.Store, 0, 2)
			for _, suffix := range []string{"1", "2"} {
				path := filepath.Join(state, "db-"+suffix)
				binding := writeranchor.Binding{Authority: h("a"), Scope: h("b"), Lineage: h(suffix)}
				if err := installGenesis(ctx, path, binding, previous.Head); err != nil {
					t.Fatal(err)
				}
				if err := installGenesis(ctx, path, binding, previous.Head); err != nil {
					t.Fatalf("genesis replay: %v", err)
				}
				store, err := writeranchor.Open(ctx, path, binding, true)
				if err != nil {
					t.Fatal(err)
				}
				defer store.Close()
				stores = append(stores, store)
			}
			if err := writeGenerationRecord(dir, previous); err != nil {
				t.Fatal(err)
			}
			if err := writeGenerationRecord(dir, next); err != nil {
				t.Fatal(err)
			}
			if cut > 0 {
				if err := stores[0].Prepare(ctx, advance); err != nil {
					t.Fatal(err)
				}
			}
			if cut > 1 && cut != 5 {
				if err := stores[1].Prepare(ctx, advance); err != nil {
					t.Fatal(err)
				}
			}
			if cut > 2 {
				if err := stores[0].Commit(ctx, advance); err != nil {
					t.Fatal(err)
				}
			}
			if cut == 4 {
				if err := stores[1].Commit(ctx, advance); err != nil {
					t.Fatal(err)
				}
			}
			svc := Service{journal: stores[0], headStore: stores[1], current: previous, stateDir: dir}
			if _, err := svc.VerifyCurrent(ctx, first); err == nil {
				t.Fatal("superseded dispatch reopened at cut", name)
			}
			rec, err := svc.Current(ctx)
			if cut == 5 {
				if !errors.Is(err, ErrConflict) {
					t.Fatalf("lost independent hold: %v", err)
				}
				remaining, e := stores[1].Published(ctx)
				if e != nil || remaining != previous.Head {
					t.Fatal("restored store mutated")
				}
				return
			}
			if err != nil || rec != next {
				t.Fatalf("recovery: %+v %v", rec, err)
			}
			for _, store := range stores {
				rcpt, e := store.Original(ctx, advance.RequestID)
				if e != nil || rcpt.Advance != advance || rcpt.State != "committed" {
					t.Fatalf("original receipt %v %v", rcpt, e)
				}
			}
		})
	}
}

func TestImportedGenesisRejectsSharedDeviceWithoutCreatingFiles(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	initial := testAllocation(h("a"), h("f"), h("c"), h("1"), h("2"), "55555555-5555-4555-8555-555555555555", 20, 82)
	root := t.TempDir()
	cfg := ProvisionConfig{JournalPath: filepath.Join(root, "journal.db"), HeadStorePath: filepath.Join(root, "head.db"), StateDir: root, Initial: initial, Binding: writeranchor.Binding{Authority: h("1"), Scope: h("2"), Lineage: h("3")}, HeadBinding: writeranchor.Binding{Authority: h("4"), Scope: h("5"), Lineage: h("6")}}
	if _, err := ProvisionImported(t.Context(), cfg); err == nil {
		t.Fatal("same-device genesis allowed")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("unexpected effects %+v %v", entries, err)
	}
}
