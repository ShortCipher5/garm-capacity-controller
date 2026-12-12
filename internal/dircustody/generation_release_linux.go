//go:build linux

package dircustody

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"golang.org/x/sys/unix"
)

// Archive only the original retired generation's advisory loop claim. The
// caller must already have authenticated the writer release and independent
// predecessor checkpoint. A live fd, any conflicting record, or an ambiguous
// prior attempt keeps the successor held.
func archiveGenerationLock(root, name, id string, want []byte) error {
	dir, err := lockDirectory(root)
	if err != nil {
		return err
	}
	defer dir.Close()
	archived := id + "-" + name + ".released"
	raw, err := readRecord(dir, archived)
	if err == nil {
		if bytes.Equal(bytes.TrimSpace(raw), want) {
			return nil
		}
		return ErrHeld
	}
	if !errors.Is(err, errRecordAbsent) {
		return err
	}
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return ErrHeld
	}
	file := os.NewFile(uintptr(fd), name)
	defer file.Close()
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFREG|0600 || st.Uid != 0 || st.Nlink != 1 || unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrHeld
	}
	raw, err = io.ReadAll(io.LimitReader(file, 4097))
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), want) {
		return ErrHeld
	}
	if unix.Renameat2(int(dir.Fd()), name, int(dir.Fd()), archived, unix.RENAME_NOREPLACE) != nil || dir.Sync() != nil {
		return ErrHeld
	}
	return nil
}
func archivePredecessor(ctx context.Context, in HostGenerationSpec) error {
	e, err := ReadHostGeneration(in.HandoffDirectory, in.Epoch-1)
	if err != nil || e.Result.Allocation.Digest() != in.PreviousSHA256 {
		return ErrHeld
	}
	a := e.Result.Allocation
	name := fmt.Sprintf("loop-%d.lock", a.LoopIndex)
	allocated := struct {
		AllocationID string `json:"allocation_id"`
		BootID       string `json:"boot_id"`
		LoopIndex    uint32 `json:"loop_index"`
		DiskSequence uint64 `json:"disk_sequence"`
	}{a.ID, a.BootID, a.LoopIndex, a.DiskSequence}
	if err := archiveGenerationLock(in.Storage.LoopReservationDir, name, a.ID, canonical(allocated)); err != nil {
		return err
	}
	commissioned := loopReservationRecord{AllocationSHA256: a.Digest(), BootID: a.BootID, LoopIndex: a.LoopIndex, DiskSequence: a.DiskSequence}
	if err := archiveGenerationLock(e.Platform.LoopReservationDir, name, a.ID, canonical(commissioned)); err != nil {
		return err
	}
	pin := e.Platform.DaemonDevicePin
	if pin.BirthID != a.DomainID || pin.PinPath != filepath.Join(in.DevicePinRoot, "dir-daemon-devices-"+a.DomainID) {
		return ErrHeld
	}
	return nativedevice.RetireDirDaemonFilter(ctx, pin, in.DeviceRegistry)
}
