//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// RetirementGenerationConfig retains the original provisioned journal and
// independent monotonic-head device. Successor files are siblings on those
// same devices and are created only after the original is terminal.
type RetirementGenerationConfig struct {
	Journal, HeadStore, Receipts string
	Enrollment                   RetirementEnrollment
	HeadAuthority, HeadLineage   string
	OriginalHead                 Head
	Role                         string
	WriterKey                    ed25519.PublicKey
}
type retirementGeneration struct {
	RetirementGenerationConfig
	separateDevices func(*Store, *Store) bool
}

type retirementGenerationRecord struct {
	Epoch        uint64             `json:"epoch"`
	Allocation   string             `json:"allocation_sha256"`
	Previous     string             `json:"previous_sha256"`
	Terminal     GenerationTerminal `json:"original_terminal"`
	Genesis      Head               `json:"genesis"`
	PreviousHead Head               `json:"previous_head"`
}

// ForAllocation retains the provisioned authority, lineage and transport owner.
// The native owner binds constructive dispatch to this generation's exact owner scope.
func (c RetirementGenerationConfig) ForAllocation(a nativeidentity.DirAllocation) RetirementEnrollment {
	e := c.Enrollment
	e.OwnerGeneration = a.OwnerIncarnation
	if c.Role == RetirementRoleNative {
		e.Binding.Scope = a.OwnerScopeSHA256
	}
	return e
}
func generationFile(path string, epoch uint64) string {
	if epoch == 1 {
		return path
	}
	return fmt.Sprintf("%s.generation-%d", path, epoch)
}

// Build the SQLite file under a private temporary name so a crash during
// schema creation cannot leave a partially initialized named segment.
func initializeGenerationSegment(ctx context.Context, path string, binding Binding, genesis Head) error {
	parent := filepath.Dir(path)
	d, err := os.MkdirTemp(parent, ".segment-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(d)
	tmp := filepath.Join(d, "segment.db")
	if err := Initialize(ctx, tmp, binding, genesis); err != nil {
		return err
	}
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, path, unix.RENAME_NOREPLACE); err != nil && !errors.Is(err, unix.EEXIST) {
		return err
	}
	f, err := os.Open(parent)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func generationMarker(path string, epoch uint64) string {
	return generationFile(path, epoch) + ".enrollment"
}
func (c retirementGeneration) open(ctx context.Context, epoch uint64, a nativeidentity.DirAllocation, genesis Head) (*Store, *ProvisionedRetirementHeads, error) {
	e := c.ForAllocation(a)
	s, err := Open(ctx, generationFile(c.Journal, epoch), e.Binding, true)
	if err != nil {
		return nil, nil, err
	}
	var seed string
	head, err := s.Published(ctx)
	if err != nil || s.db.QueryRowContext(ctx, "SELECT genesis FROM lineage WHERE id=1").Scan(&seed) != nil || seed != genesis.CheckpointSHA256 {
		s.Close()
		return nil, nil, ErrConflict
	}
	// The independent store must separately prove the same head and genesis.
	h, err := openProvisionedRetirementHeads(ctx, generationFile(c.HeadStore, epoch), e, c.HeadAuthority, c.HeadLineage, head, s, c.separateDevices)
	if err != nil {
		s.Close()
		return nil, nil, err
	}
	if h.store.db.QueryRowContext(ctx, "SELECT genesis FROM lineage WHERE id=1").Scan(&seed) != nil || seed != genesis.CheckpointSHA256 {
		s.Close()
		h.Close()
		return nil, nil, ErrConflict
	}
	return s, h, nil
}
func (c RetirementGenerationConfig) record(epoch uint64) (retirementGenerationRecord, error) {
	var out retirementGenerationRecord
	b, err := readGenerationFile(generationMarker(c.HeadStore, epoch))
	if err != nil {
		return out, err
	}
	if json.Unmarshal(b, &out) != nil || out.Epoch != epoch || !out.Genesis.valid() || out.Genesis.Epoch != 1 {
		return out, ErrConflict
	}
	raw, _ := json.Marshal(out)
	if !bytes.Equal(raw, b) {
		return out, ErrConflict
	}
	return out, nil
}
func (c RetirementGenerationConfig) originalTerminal(ctx context.Context, journal *Store, prev nativeidentity.DirAllocation, proof GenerationTerminal) (Head, error) {
	st, err := journal.Inspect(ctx)
	if err != nil || st.Pending != nil || st.LatestCommitted == nil || st.LatestCommitted.Next != st.Head {
		return Head{}, ErrConflict
	}
	if c.Role == RetirementRoleStorage {
		if st.Head != proof.Release.StorageCheckpoint {
			return Head{}, ErrConflict
		}
	} else {
		expected := retirementHash("native-dir-write-allocation/v1", prev.RequestKey, "delete")
		f, err := retirementReceiptDirectory(c.Receipts)
		if err != nil {
			return Head{}, err
		}
		defer f.Close()
		tr, err := readRetirementTransition(int(f.Fd()), journal.binding, *st.LatestCommitted)
		if err != nil || tr.Kind != "spend" || tr.Spend.Generation != prev.OwnerIncarnation || tr.Spend.Allocation != expected || tr.Spend.Incarnation != proof.Release.NativeDeleteAttempt {
			return Head{}, ErrConflict
		}
	}
	return st.Head, nil
}

// OpenGeneration opens a previously sealed segment, or atomically publishes
// the next one after verifying both original stores and the signed terminal.
// Callers independently authenticate the exact current fence before supplying
// its predecessor and successor. Missing files of a published segment stay held.
func (c RetirementGenerationConfig) OpenGeneration(ctx context.Context, epoch uint64, prev, a nativeidentity.DirAllocation, proof GenerationTerminal) (*Store, *ProvisionedRetirementHeads, error) {
	return (retirementGeneration{c, separateRetirementDevices}).openGeneration(ctx, epoch, prev, a, proof)
}
func (c retirementGeneration) openGeneration(ctx context.Context, epoch uint64, prev, a nativeidentity.DirAllocation, proof GenerationTerminal) (*Store, *ProvisionedRetirementHeads, error) {
	if ctx == nil || ctx.Err() != nil || epoch == 0 || !a.Valid() || !a.Staged() || !c.Enrollment.valid() || !c.OriginalHead.valid() || c.OriginalHead.Epoch != 1 ||
		(c.Role != RetirementRoleStorage && c.Role != RetirementRoleNative) || len(c.WriterKey) != ed25519.PublicKeySize {
		return nil, nil, ErrConflict
	}
	if epoch == 1 {
		if c.ForAllocation(a) != c.Enrollment {
			return nil, nil, ErrConflict
		}
		return c.open(ctx, 1, a, c.OriginalHead)
	}
	genesis, err := GenerationRetirementHead(c.Enrollment.Binding, c.Role, prev, a, epoch)
	if err != nil || !proof.Verify(epoch-1, prev, c.WriterKey) {
		return nil, nil, ErrConflict
	}
	dir := filepath.Dir(c.HeadStore)
	lock, err := os.Open(dir)
	if err != nil {
		return nil, nil, err
	}
	defer lock.Close()
	if syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) != nil {
		return nil, nil, ErrHeld
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	seed := c.OriginalHead
	if epoch == 2 {
		if c.ForAllocation(prev) != c.Enrollment {
			return nil, nil, ErrConflict
		}
	} else {
		parent, err := c.record(epoch - 1)
		if err != nil || parent.Allocation != prev.Digest() {
			return nil, nil, ErrConflict
		}
		seed = parent.Genesis
	}
	old, oldHeads, err := c.open(ctx, epoch-1, prev, seed)
	if err != nil {
		return nil, nil, err
	}
	defer old.Close()
	defer oldHeads.Close()
	originalHead, err := c.originalTerminal(ctx, old, prev, proof)
	if err != nil {
		return nil, nil, err
	}
	rec := retirementGenerationRecord{epoch, a.Digest(), prev.Digest(), proof, genesis, originalHead}
	prior, err := c.record(epoch)
	if err == nil {
		if prior != rec {
			return nil, nil, ErrConflict
		}
		return c.open(ctx, epoch, a, genesis)
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, nil, err
	}
	e := c.ForAllocation(a)
	headBinding, err := RetirementHeadBinding(e, c.HeadAuthority, c.HeadLineage)
	if err != nil {
		return nil, nil, err
	}
	for _, f := range []struct {
		path string
		b    Binding
	}{{c.Journal, e.Binding}, {c.HeadStore, headBinding}} {
		path := generationFile(f.path, epoch)
		_, err := os.Lstat(path)
		if errors.Is(err, os.ErrNotExist) {
			if err := initializeGenerationSegment(ctx, path, f.b, genesis); err != nil {
				return nil, nil, err
			}
		} else if err != nil {
			return nil, nil, err
		}
	}
	j, h, err := c.open(ctx, epoch, a, genesis)
	if err != nil {
		return nil, nil, err
	}
	current, err := j.Published(ctx)
	raw, _ := json.Marshal(rec)
	oldHead, oldErr := old.Published(ctx)
	recordedHead, headErr := oldHeads.CurrentRetirementHead(ctx, old.binding, prev.OwnerIncarnation)
	if oldErr != nil || headErr != nil || oldHead != originalHead || recordedHead != originalHead || err != nil || current != genesis || publishGenerationRecord(dir, filepath.Base(generationMarker(c.HeadStore, epoch)), raw) != nil {
		j.Close()
		h.Close()
		return nil, nil, ErrConflict
	}
	return j, h, nil
}
