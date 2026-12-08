package managedwriter

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type fixtureCheckpointRemote struct{ garmmanagement.Remote }

func (fixtureCheckpointRemote) ManagementIdentity() string { return strings.Repeat("c", 64) }
func (fixtureCheckpointRemote) UpdatePool(context.Context, string, string, garmapi.PoolUpdate) (garmapi.ManagedPool, error) {
	panic("fixture must never call stock")
}

func TestReadOnlyResumeRefusesLostLocalCustodyBeforeProtectedOpen(t *testing.T) {
	ctx := t.Context()
	directory, other := t.TempDir(), t.TempDir()
	for _, p := range []string{directory, other} {
		if err := os.Chmod(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	path, lock := filepath.Join(directory, "settings.db"), filepath.Join(other, "owner.lock")
	if err := os.WriteFile(lock, nil, 0600); err != nil {
		t.Fatal(err)
	}
	original, err := garmmanagement.InitializeJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	lineage := original.Lineage()
	if _, err := garmmanagement.New(fixtureCheckpointRemote{}, original); err != nil {
		t.Fatal(err)
	}
	if err := original.Close(); err != nil {
		t.Fatal(err)
	}
	cp, err := garmmanagement.InspectWriterCustody(ctx, path, lineage, lock)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := garmmanagement.OpenWriterCustody(ctx, path, lineage, garmmanagement.WriterCustodyPin{LockPath: lock, LockDevice: cp.LockDevice, LockInode: cp.LockInode, JournalDevice: cp.JournalDevice, JournalInode: cp.JournalInode, CheckpointSHA256: cp.CheckpointSHA256})
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()
	s := &Service{options: Options{ReadOnly: true}, custody: holder, journal: holder.Journal(), stopped: true, terminal: make(chan error, 1)}
	defer s.Close()
	if err := os.Rename(path, path+".displaced"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("unreviewed journal"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := s.Resume(ctx); !errors.Is(err, garmmanagement.ErrWriterCheckpointMismatch) {
		t.Fatal("resume reached protected network open without custody", err)
	}
	if !s.stopped || s.server != nil || s.done != nil || s.session != nil {
		t.Fatal("resume exposed a protected listener on refusal")
	}
	if _, err := garmmanagement.InspectWriterCustody(ctx, path, lineage, lock); !errors.Is(err, garmmanagement.ErrWriterCustodyBusy) {
		t.Fatal("failed resume released original ownership", err)
	}
}
