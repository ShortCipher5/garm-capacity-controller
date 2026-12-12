//go:build linux

package dirfence

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

func recordExists(dir *os.File, name string) (bool, error) {
	var st unix.Stat_t
	err := unix.Fstatat(int(dir.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return false, nil
	}
	if err != nil {
		return false, ErrConflict
	}
	return true, nil
}

// Both stores prepare the same operation before either may publish it. A
// committed store never backfills a restored copy without its original hold.
func finishPromotion(ctx context.Context, journal, head *writeranchor.Store, previous, next GenerationRecord) error {
	if !previous.Valid() || !next.Valid() || next.Epoch != previous.Epoch+1 || next.PreviousAllocationSHA != previous.AllocationSHA256 || next.ScopeKey != previous.ScopeKey {
		return ErrConflict
	}
	advance := writeranchor.Advance{RequestID: CheckpointDigest("promote-request/"+next.ScopeKey, next.Epoch, next.AllocationSHA256, previous.AllocationSHA256), Previous: previous.Head, Next: next.Head}
	stores := []*writeranchor.Store{journal}
	if head != nil {
		stores = append(stores, head)
	}
	states := make([]writeranchor.Status, len(stores))
	committed := false
	for i, store := range stores {
		st, err := store.Inspect(ctx)
		if err != nil || (st.Pending != nil && *st.Pending != advance) {
			return ErrConflict
		}
		switch st.Head {
		case advance.Next:
			if st.LatestCommitted == nil || *st.LatestCommitted != advance || st.Pending != nil || (i == 1 && !committed) {
				return ErrConflict
			}
			committed = true
		case advance.Previous:
		default:
			return ErrConflict
		}
		states[i] = st
	}
	for i, st := range states {
		if st.Head == advance.Previous && st.Pending == nil {
			if committed || stores[i].Prepare(ctx, advance) != nil {
				return ErrConflict
			}
		}
	}
	for i, st := range states {
		if st.Head == advance.Previous && stores[i].Commit(ctx, advance) != nil {
			return ErrConflict
		}
	}
	return nil
}

// RecoverImportedHead is a serving-time operation, distinct from read-only
// preflight. A protected immutable proposal records the promoter's exact
// decision before either database is modified. No absent store is created.
func RecoverImportedHead(ctx context.Context, cfg OpenConfig, initial nativeidentity.DirAllocation) (writeranchor.Head, error) {
	var zero writeranchor.Head
	if ctx == nil || !initial.Valid() || !initial.Staged() || cfg.HeadStorePath == "" || cfg.Binding == cfg.HeadBinding || requireSeparateDevices(cfg.JournalPath, cfg.HeadStorePath) != nil {
		return zero, ErrConflict
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return zero, ErrConflict
	}
	journal, err := writeranchor.Open(ctx, cfg.JournalPath, cfg.Binding, true)
	if err != nil {
		return zero, ErrConflict
	}
	defer journal.Close()
	head, err := writeranchor.Open(ctx, cfg.HeadStorePath, cfg.HeadBinding, true)
	if err != nil {
		return zero, ErrConflict
	}
	defer head.Close()
	h, err := head.Inspect(ctx)
	if err != nil {
		return zero, ErrConflict
	}
	current, err := readGenerationRecord(dir, h.Head.Epoch)
	if err != nil || current.Head != h.Head || verifyGenesis(ctx, dir, current, initial) != nil {
		return zero, ErrConflict
	}
	if found, err := recordExists(dir, recordFileName(current.Epoch+1)); err != nil {
		return zero, err
	} else if found {
		next, err := readGenerationRecord(dir, current.Epoch+1)
		if err != nil || finishPromotion(ctx, journal, head, current, next) != nil {
			return zero, ErrConflict
		}
	}
	return ImportedHead(ctx, cfg, initial)
}

// ProvisionImported creates both genesis stores under a durable, original-only
// intent. After the immutable genesis record exists, loss of either original
// store is a hold. A torn temporary database is never adopted or reset.
func ProvisionImported(ctx context.Context, cfg ProvisionConfig) (GenerationRecord, error) {
	var zero GenerationRecord
	if ctx == nil || ctx.Err() != nil || !cfg.Initial.Staged() || !cfg.Initial.Valid() || cfg.HeadStorePath == "" || cfg.HeadBinding == cfg.Binding || requireSeparateDevices(filepath.Dir(cfg.JournalPath), filepath.Dir(cfg.HeadStorePath)) != nil {
		return zero, ErrConflict
	}
	dir, err := openStateDir(cfg.StateDir)
	if err != nil {
		return zero, err
	}
	defer dir.Close()
	if unix.Flock(int(dir.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return zero, ErrConflict
	}
	scope, sha := ScopeKey(cfg.Initial), cfg.Initial.Digest()
	rec := GenerationRecord{ScopeKey: scope, Epoch: 1, AllocationSHA256: sha, Allocation: cfg.Initial, Head: writeranchor.Head{Epoch: 1, CheckpointSHA256: CheckpointDigest(scope, 1, sha, "")}}
	complete, err := recordExists(dir, recordFileName(1))
	if err != nil {
		return zero, err
	}
	if complete {
		orig, err := readGenerationRecord(dir, 1)
		if err != nil || orig != rec {
			return zero, ErrConflict
		}
		for _, db := range []struct {
			path    string
			binding writeranchor.Binding
		}{{cfg.JournalPath, cfg.Binding}, {cfg.HeadStorePath, cfg.HeadBinding}} {
			st, err := writeranchor.Open(ctx, db.path, db.binding, false)
			if err != nil {
				return zero, ErrConflict
			}
			st.Close()
		}
		return rec, nil
	}
	const intent = "genesis-intent.json"
	found, err := recordExists(dir, intent)
	if err != nil {
		return zero, err
	}
	if found {
		orig, err := readNamedRecord(dir, intent, 1)
		if err != nil || orig != rec {
			return zero, ErrConflict
		}
	} else {
		for _, path := range []string{cfg.HeadStorePath, cfg.JournalPath} {
			if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
				return zero, ErrConflict
			}
		}
		if err := writeNamedRecord(dir, intent, rec); err != nil {
			return zero, err
		}
	}
	for _, db := range []struct {
		path    string
		binding writeranchor.Binding
	}{{cfg.JournalPath, cfg.Binding}, {cfg.HeadStorePath, cfg.HeadBinding}} {
		if err := installGenesis(ctx, db.path, db.binding, rec.Head); err != nil {
			return zero, err
		}
	}
	if err := writeGenerationRecord(dir, rec); err != nil {
		return zero, err
	}
	return rec, nil
}

func installGenesis(ctx context.Context, path string, binding writeranchor.Binding, head writeranchor.Head) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return ErrConflict
	}
	dir, err := openStateDir(filepath.Dir(path))
	if err != nil {
		return err
	}
	defer dir.Close()
	found, err := recordExists(dir, filepath.Base(path))
	if err != nil {
		return err
	}
	if !found {
		name := ".creating-" + rand.Text() + ".db"
		tmp := filepath.Join(filepath.Dir(path), name)
		if err := writeranchor.Initialize(ctx, tmp, binding, head); err != nil {
			return ErrConflict
		}
		if unix.Renameat2(int(dir.Fd()), name, int(dir.Fd()), filepath.Base(path), unix.RENAME_NOREPLACE) != nil || dir.Sync() != nil {
			return ErrConflict
		}
	}
	store, err := writeranchor.Open(ctx, path, binding, false)
	if err != nil {
		return ErrConflict
	}
	defer store.Close()
	pub, err := store.Published(ctx)
	if err != nil || pub != head {
		return ErrConflict
	}
	return nil
}
