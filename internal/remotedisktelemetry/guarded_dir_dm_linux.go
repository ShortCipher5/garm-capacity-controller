package remotedisktelemetry

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"unsafe"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

// Structured sentinel errors wrapping ErrGuardedDirObservation so callers can
// both preserve fail-closed behavior and report exact hold diagnostics.
var (
	ErrGuardedDirBusy             = fmt.Errorf("%w: storage busy (EBUSY)", ErrGuardedDirObservation)
	ErrGuardedDirIdentityMismatch = fmt.Errorf("%w: storage identity mismatch", ErrGuardedDirObservation)
	ErrGuardedDirFenceLost        = fmt.Errorf("%w: exclusion or platform fence lost", ErrGuardedDirObservation)
	ErrGuardedDirUnreclaimed      = fmt.Errorf("%w: storage still reachable after teardown", ErrGuardedDirObservation)
)

const (
	dmIoctlSize    = 312
	dmTargetSize   = 40
	dmBufferSize   = 4096
	dmVersionMajor = 4
	dmVersionMinor = 0
	dmVersionPatch = 0

	dmNameLen = 128
	dmUUIDLen = 129

	dmDevCreate   = 0xc138fd03
	dmDevRemove   = 0xc138fd04
	dmDevSuspend  = 0xc138fd06
	dmDevStatus   = 0xc138fd07
	dmTableLoad   = 0xc138fd09
	dmTableStatus = 0xc138fd0c

	dmSuspendFlag       = 1 << 1
	dmStatusTableFlag   = 1 << 4
	dmActivePresentFlag = 1 << 5
	dmDeferredRemove    = 1 << 17
)

type dmIoctlHeader struct {
	Version     [3]uint32
	DataSize    uint32
	DataStart   uint32
	TargetCount uint32
	OpenCount   int32
	Flags       uint32
	EventNr     uint32
	Padding     uint32
	Dev         uint64
	Name        [dmNameLen]byte
	UUID        [dmUUIDLen]byte
	Data        [7]byte
}

type dmTargetSpec struct {
	SectorStart uint64
	Length      uint64
	Status      int32
	Next        uint32
	TargetType  [16]byte
}

func openDMControl() (*os.File, error) {
	ctl, err := readGuardedDirPath("/dev/mapper/control", unix.O_RDWR)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(int(ctl.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFCHR ||
		st.Uid != 0 || st.Mode&0o077 != 0 ||
		unix.Major(uint64(st.Rdev)) != 10 || unix.Minor(uint64(st.Rdev)) != 236 {
		_ = ctl.Close()
		return nil, ErrGuardedDirIdentityMismatch
	}
	return ctl, nil
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

func encodeDMHeader(buf []byte, name, uuid string, flags, targetCount uint32) {
	clear(buf)
	hdr := dmIoctlHeader{
		Version:     [3]uint32{dmVersionMajor, dmVersionMinor, dmVersionPatch},
		DataSize:    uint32(len(buf)),
		DataStart:   dmIoctlSize,
		TargetCount: targetCount,
		Flags:       flags,
	}
	copy(hdr.Name[:dmNameLen-1], name)
	copy(hdr.UUID[:dmUUIDLen-1], uuid)
	var tmp bytes.Buffer
	_ = binary.Write(&tmp, binary.LittleEndian, hdr)
	copy(buf[:dmIoctlSize], tmp.Bytes())
}

func decodeDMHeader(buf []byte) (dmIoctlHeader, error) {
	var hdr dmIoctlHeader
	if len(buf) < dmIoctlSize {
		return hdr, ErrGuardedDirIdentityMismatch
	}
	if err := binary.Read(bytes.NewReader(buf[:dmIoctlSize]), binary.LittleEndian, &hdr); err != nil {
		return hdr, ErrGuardedDirIdentityMismatch
	}
	return hdr, nil
}

func dmCall(fd int, req uintptr, buf []byte) (dmIoctlHeader, syscallErr) {
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(fd), req, uintptr(unsafe.Pointer(&buf[0])))
	if errno != 0 {
		return dmIoctlHeader{}, syscallErr{errno: errno}
	}
	hdr, err := decodeDMHeader(buf)
	if err != nil {
		return dmIoctlHeader{}, syscallErr{err: err}
	}
	return hdr, syscallErr{}
}

type syscallErr struct {
	errno unix.Errno
	err   error
}

func (e syscallErr) failed() bool { return e.errno != 0 || e.err != nil }

// encodeLinearTarget appends a single dm-linear target specification (starting
// at sector 0 for length sectors backed by 7:<loopIndex> offset 0) into buf
// starting at offset dmIoctlSize.
func encodeLinearTarget(buf []byte, sectors uint64, loopIndex uint32) error {
	params := fmt.Sprintf("7:%d 0\x00", loopIndex)
	need := dmIoctlSize + dmTargetSize + len(params)
	need = (need + 7) &^ 7
	if need > len(buf) || sectors == 0 {
		return ErrGuardedDirIdentityMismatch
	}
	var spec dmTargetSpec
	spec.SectorStart = 0
	spec.Length = sectors
	spec.Next = uint32(need - dmIoctlSize)
	copy(spec.TargetType[:], "linear")
	var tmp bytes.Buffer
	if err := binary.Write(&tmp, binary.LittleEndian, spec); err != nil {
		return ErrGuardedDirIdentityMismatch
	}
	copy(buf[dmIoctlSize:dmIoctlSize+dmTargetSize], tmp.Bytes())
	copy(buf[dmIoctlSize+dmTargetSize:], params)
	return nil
}

// validateLinearTable verifies that a DM_TABLE_STATUS response contains one
// exact linear mapping 0 <sectors> linear 7:<loopIndex> 0.
func validateLinearTable(buf []byte, hdr dmIoctlHeader, sectors uint64, loopIndex uint32) bool {
	if hdr.TargetCount != 1 || hdr.DataStart < dmIoctlSize || int(hdr.DataStart)+dmTargetSize > len(buf) {
		return false
	}
	off := int(hdr.DataStart)
	var spec dmTargetSpec
	if err := binary.Read(bytes.NewReader(buf[off:off+dmTargetSize]), binary.LittleEndian, &spec); err != nil {
		return false
	}
	if spec.SectorStart != 0 || spec.Length != sectors || cString(spec.TargetType[:]) != "linear" {
		return false
	}
	paramStart := off + dmTargetSize
	paramEnd := len(buf)
	if spec.Next > 0 && off+int(spec.Next) < paramEnd {
		paramEnd = off + int(spec.Next)
	}
	if paramStart >= paramEnd {
		return false
	}
	params := strings.Fields(cString(buf[paramStart:paramEnd]))
	wantDev := fmt.Sprintf("7:%d", loopIndex)
	return len(params) == 2 && params[0] == wantDev && params[1] == "0"
}

// CreateGuardedDirDM creates and activates an exclusive dm-linear block device
// mapping 0..sectors to loop device 7:<loopIndex> offset 0.
func CreateGuardedDirDM(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, error) {
	var zero nativeidentity.DirDeviceMapper
	if name == "" || uuid == "" || sectors == 0 {
		return zero, ErrGuardedDirIdentityMismatch
	}
	ctl, err := openDMControl()
	if err != nil {
		return zero, err
	}
	defer ctl.Close()
	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, name, uuid, 0, 0)
	hdr, callErr := dmCall(int(ctl.Fd()), dmDevCreate, buf)
	if callErr.failed() {
		if callErr.errno == unix.EBUSY {
			return zero, ErrGuardedDirBusy
		}
		return zero, ErrGuardedDirObservation
	}
	cleanup := func() {
		encodeDMHeader(buf, name, uuid, 0, 0)
		_, _ = dmCall(int(ctl.Fd()), dmDevRemove, buf)
	}
	encodeDMHeader(buf, name, uuid, 0, 1)
	if err := encodeLinearTarget(buf, sectors, loopIndex); err != nil {
		cleanup()
		return zero, err
	}
	if _, callErr := dmCall(int(ctl.Fd()), dmTableLoad, buf); callErr.failed() {
		cleanup()
		if callErr.errno == unix.EBUSY {
			return zero, ErrGuardedDirBusy
		}
		return zero, ErrGuardedDirObservation
	}
	// DM_DEV_SUSPEND without DM_SUSPEND_FLAG resumes and activates the loaded table.
	encodeDMHeader(buf, name, uuid, 0, 0)
	hdr, callErr = dmCall(int(ctl.Fd()), dmDevSuspend, buf)
	if callErr.failed() || hdr.Flags&dmActivePresentFlag == 0 || hdr.Flags&dmSuspendFlag != 0 {
		cleanup()
		return zero, ErrGuardedDirObservation
	}
	major := unix.Major(hdr.Dev)
	minor := unix.Minor(hdr.Dev)
	dmDev, err := readGuardedDirPath(fmt.Sprintf("/dev/dm-%d", minor), unix.O_RDONLY)
	if err != nil {
		cleanup()
		return zero, err
	}
	defer dmDev.Close()
	var st unix.Stat_t
	var seq uint64
	_, _, seqErr := unix.Syscall(unix.SYS_IOCTL, uintptr(dmDev.Fd()), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq)))
	if unix.Fstat(int(dmDev.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK ||
		unix.Major(uint64(st.Rdev)) != major || unix.Minor(uint64(st.Rdev)) != minor ||
		seqErr != 0 || seq == 0 {
		cleanup()
		return zero, ErrGuardedDirIdentityMismatch
	}
	dm := nativeidentity.DirDeviceMapper{
		Name:          name,
		UUID:          uuid,
		DeviceMajor:   major,
		DeviceMinor:   minor,
		DiskSequence:  seq,
		LinearSectors: sectors,
	}
	if !dm.Valid() || VerifyGuardedDirDM(dm, loopIndex) != nil {
		cleanup()
		return zero, ErrGuardedDirIdentityMismatch
	}
	return dm, nil
}

// LookupGuardedDirDM resolves an enrolled dm-linear device by its exact
// name+UUID without trusting caller-supplied major/minor or disk sequence:
// the kernel header reports the authoritative device numbers, and the linear
// table must point exclusively at 7:<loopIndex>. It returns present=false
// only on positive ENXIO absence, so a crash-interrupted allocation can adopt
// or recreate the exact device after a restart.
func LookupGuardedDirDM(name, uuid string, loopIndex uint32, sectors uint64) (nativeidentity.DirDeviceMapper, bool, error) {
	var zero nativeidentity.DirDeviceMapper
	if name == "" || uuid == "" || sectors == 0 {
		return zero, false, ErrGuardedDirIdentityMismatch
	}
	ctl, err := openDMControl()
	if err != nil {
		return zero, false, err
	}
	defer ctl.Close()
	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, name, uuid, 0, 0)
	hdr, callErr := dmCall(int(ctl.Fd()), dmDevStatus, buf)
	if callErr.failed() {
		if callErr.errno == unix.ENXIO {
			return zero, false, nil
		}
		return zero, false, ErrGuardedDirObservation
	}
	if cString(hdr.Name[:]) != name || cString(hdr.UUID[:]) != uuid ||
		hdr.Flags&dmActivePresentFlag == 0 || hdr.Flags&dmSuspendFlag != 0 || hdr.Flags&dmDeferredRemove != 0 ||
		!validateLinearTable(buf, hdr, sectors, loopIndex) {
		return zero, false, ErrGuardedDirIdentityMismatch
	}
	major := unix.Major(hdr.Dev)
	minor := unix.Minor(hdr.Dev)
	dmDev, err := readGuardedDirPath(fmt.Sprintf("/dev/dm-%d", minor), unix.O_RDONLY)
	if err != nil {
		return zero, false, ErrGuardedDirIdentityMismatch
	}
	defer dmDev.Close()
	var st unix.Stat_t
	var seq uint64
	_, _, seqErr := unix.Syscall(unix.SYS_IOCTL, uintptr(dmDev.Fd()), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq)))
	if unix.Fstat(int(dmDev.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK ||
		unix.Major(uint64(st.Rdev)) != major || unix.Minor(uint64(st.Rdev)) != minor || seqErr != 0 || seq == 0 {
		return zero, false, ErrGuardedDirIdentityMismatch
	}
	dm := nativeidentity.DirDeviceMapper{Name: name, UUID: uuid, DeviceMajor: major, DeviceMinor: minor, DiskSequence: seq, LinearSectors: sectors}
	if !dm.Valid() || VerifyGuardedDirDM(dm, loopIndex) != nil {
		return zero, false, ErrGuardedDirIdentityMismatch
	}
	return dm, true, nil
}

// VerifyGuardedDirDM verifies that the enrolled dm-linear device exists, has
// the exact UUID, device major/minor, disk sequence, and active linear table
// pointing exclusively at 7:<loopIndex> offset 0.
func VerifyGuardedDirDM(dm nativeidentity.DirDeviceMapper, loopIndex uint32) error {
	if !dm.Valid() {
		return ErrGuardedDirIdentityMismatch
	}
	ctl, err := openDMControl()
	if err != nil {
		return err
	}
	defer ctl.Close()
	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, dm.Name, "", dmStatusTableFlag, 0)
	hdr, callErr := dmCall(int(ctl.Fd()), dmTableStatus, buf)
	if callErr.failed() {
		return ErrGuardedDirIdentityMismatch
	}
	if cString(hdr.Name[:]) != dm.Name || cString(hdr.UUID[:]) != dm.UUID ||
		unix.Major(hdr.Dev) != dm.DeviceMajor || unix.Minor(hdr.Dev) != dm.DeviceMinor ||
		hdr.Flags&dmActivePresentFlag == 0 || hdr.Flags&dmSuspendFlag != 0 ||
		hdr.Flags&dmDeferredRemove != 0 ||
		!validateLinearTable(buf, hdr, dm.LinearSectors, loopIndex) {
		return ErrGuardedDirIdentityMismatch
	}
	dmDev, err := readGuardedDirPath(fmt.Sprintf("/dev/dm-%d", dm.DeviceMinor), unix.O_RDONLY)
	if err != nil {
		return ErrGuardedDirIdentityMismatch
	}
	defer dmDev.Close()
	var st unix.Stat_t
	if unix.Fstat(int(dmDev.Fd()), &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFBLK ||
		st.Uid != 0 || st.Mode&0o077 != 0 ||
		unix.Major(uint64(st.Rdev)) != dm.DeviceMajor || unix.Minor(uint64(st.Rdev)) != dm.DeviceMinor {
		return ErrGuardedDirIdentityMismatch
	}
	var seq uint64
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, uintptr(dmDev.Fd()), unix.BLKGETDISKSEQ, uintptr(unsafe.Pointer(&seq)))
	if errno != 0 || seq != dm.DiskSequence {
		return ErrGuardedDirIdentityMismatch
	}
	return nil
}

// RemoveGuardedDirDM performs a non-deferred DM_DEV_REMOVE on the exact
// enrolled dm-linear device and confirms post-removal absence (ENXIO).
// If any process or mount still holds the device open, the kernel refuses
// removal with EBUSY and ErrGuardedDirBusy is returned.
func RemoveGuardedDirDM(dm nativeidentity.DirDeviceMapper, current func() bool) error {
	if !dm.Valid() {
		return ErrGuardedDirIdentityMismatch
	}
	if current != nil && !current() {
		return ErrGuardedDirFenceLost
	}
	ctl, err := openDMControl()
	if err != nil {
		return err
	}
	defer ctl.Close()
	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, dm.Name, dm.UUID, 0, 0)
	hdr, callErr := dmCall(int(ctl.Fd()), dmDevStatus, buf)
	if callErr.failed() {
		return ErrGuardedDirIdentityMismatch
	}
	if cString(hdr.Name[:]) != dm.Name || cString(hdr.UUID[:]) != dm.UUID ||
		unix.Major(hdr.Dev) != dm.DeviceMajor || unix.Minor(hdr.Dev) != dm.DeviceMinor {
		return ErrGuardedDirIdentityMismatch
	}
	if hdr.OpenCount != 0 {
		return ErrGuardedDirBusy
	}
	if current != nil && !current() {
		return ErrGuardedDirFenceLost
	}
	// Strictly flags=0 (NEVER DM_DEFERRED_REMOVE).
	encodeDMHeader(buf, dm.Name, dm.UUID, 0, 0)
	if _, callErr := dmCall(int(ctl.Fd()), dmDevRemove, buf); callErr.failed() {
		if callErr.errno == unix.EBUSY {
			return ErrGuardedDirBusy
		}
		return ErrGuardedDirObservation
	}
	// Positive post-removal proof: DM_DEV_STATUS must now return ENXIO.
	encodeDMHeader(buf, dm.Name, dm.UUID, 0, 0)
	if _, statusErr := dmCall(int(ctl.Fd()), dmDevStatus, buf); statusErr.errno != unix.ENXIO {
		return ErrGuardedDirUnreclaimed
	}
	if current != nil && !current() {
		return ErrGuardedDirFenceLost
	}
	return nil
}

// IsBusyError reports whether an error indicates the kernel refused storage
// retirement because an object (mount, dm device, loop, or backing file) was busy.
func IsBusyError(err error) bool {
	return errors.Is(err, ErrGuardedDirBusy) || errors.Is(err, unix.EBUSY) || errors.Is(err, unix.EAGAIN)
}
