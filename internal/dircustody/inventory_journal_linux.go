//go:build linux

package dircustody

import (
	"bytes"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// InventoryJournal holds the same private ext4 lock that serializes physical
// generation preparation. Its zero-length history is valid only after the
// original site seal and all three independent generation directories agree.
type InventoryJournal struct {
	root, storage *os.File
	History       []HostGenerationEvidence
}

func (j *InventoryJournal) Close() {
	if j.storage != nil {
		j.storage.Close()
	}
	if j.root != nil {
		j.root.Close()
	}
}
func OpenInventoryJournal(root, storage, handoff string, expected InitialHostCommission) (*InventoryJournal, error) {
	for _, dir := range []string{root, storage, handoff} {
		if managedgarm.ValidateSupervisorFilePath(filepath.Join(dir, "inventory-record")) != nil {
			return nil, ErrHeld
		}
	}
	r, err := lockDirectory(root)
	if err != nil {
		return nil, err
	}
	j := &InventoryJournal{root: r, History: []HostGenerationEvidence{}}
	ready := false
	defer func() {
		if !ready {
			j.Close()
		}
	}()
	original, err := readRecord(r, originalSeal)
	if err != nil {
		return nil, ErrHeld
	}
	renewed, err := verifyCommissionRecord(r, expected, original)
	if err != nil {
		return nil, ErrHeld
	}
	j.storage, err = lockDirectory(storage)
	if err != nil {
		return nil, err
	}
	entries, err := r.ReadDir(4097)
	if err != nil || len(entries) > 4096 {
		return nil, ErrHeld
	}
	ids := map[string]bool{}
	for _, e := range entries {
		if e.Name() == originalSeal || renewed && e.Name() == renewalSeal {
			continue
		}
		if !e.IsDir() || !validHash(e.Name()) {
			return nil, ErrHeld
		}
		ids[e.Name()] = true
	}
	media, err := j.storage.Readdirnames(4097)
	if err != nil && err != io.EOF || len(media) != len(ids) {
		return nil, ErrHeld
	}
	owners := map[string]bool{}
	for _, id := range media {
		if !validHash(id) {
			return nil, ErrHeld
		}
		owners[id] = true
	}
	hand, err := os.Open(handoff)
	if err != nil {
		return nil, err
	}
	defer hand.Close()
	public, err := hand.ReadDir(3*len(ids) + 1)
	if err != nil && err != io.EOF || len(public) > 3*len(ids) {
		return nil, ErrHeld
	}
	names := map[string]bool{}
	prev := ""
	total := uint64(len(ids))
	for epoch := uint64(1); epoch <= total; epoch++ {
		e, err := ReadHostGeneration(handoff, epoch)
		a := e.Result.Allocation
		if err != nil || !ids[a.ID] || !owners[a.OwnerIncarnation] || a.Host != expected.Scope.Host || a.Controller != expected.Scope.Controller || a.GARMPoolID != expected.Scope.PoolID || a.GroupID != expected.Scope.GroupID || a.RepositoryID != expected.Scope.RepositoryID || a.BootID != expected.BootID || e.Previous != prev {
			return nil, ErrHeld
		}
		prev = a.Digest()
		tag := strconv.FormatUint(epoch, 10)
		rawAllocation, err := securefiles.ReadRootPublicGeneration(filepath.Join(handoff, tag+".json"))
		if err != nil || !bytes.Equal(rawAllocation, canonical(a)) {
			return nil, ErrHeld
		}
		names[tag+".json"] = true
		names["enrollment-"+tag+".json"] = true
		names["terminal-"+tag+".json"] = true
		dir, err := lockDirectory(filepath.Join(storage, a.OwnerIncarnation))
		if err != nil {
			return nil, ErrHeld
		}
		raw, err := readRecord(dir, "reservation.json")
		dir.Close()
		var record AllocationResult
		if err != nil || json.Unmarshal(raw, &record) != nil || !bytes.Equal(raw, canonical(record)) || record.Allocation != a || record.Paths != e.Result.Paths {
			return nil, ErrHeld
		}
		delete(ids, a.ID)
		delete(owners, a.OwnerIncarnation)
		j.History = append(j.History, e)
	}
	if len(ids) != 0 || len(owners) != 0 {
		return nil, ErrHeld
	}
	for _, entry := range public {
		if !names[entry.Name()] || !entry.Type().IsRegular() {
			return nil, ErrHeld
		}
	}
	ready = true
	return j, nil
}
