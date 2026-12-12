//go:build linux

package nativedevice

import (
	"encoding/binary"
	"strings"
	"testing"
)

func TestDirDaemonProgramDeniesAllBlockAndLoopControl(t *testing.T) {
	raw := DirDaemonProgram()
	if len(raw) == 0 || len(raw)%8 != 0 {
		t.Fatalf("unexpected program byte length %d", len(raw))
	}
	// Verify every block device (type=1, including major 7 loop) and char 10:237
	// (/dev/loop-control) and /dev/zfs are denied by executing our compiled BPF
	// instructions against synthetic bpf_cgroup_dev_ctx inputs.
	eval := func(devType, access, major, minor uint32) uint32 {
		// Minimal interpreter for the exact instruction set emitted by deviceProgram.
		regs := [11]uint64{}
		ctx := make([]byte, 12)
		binary.LittleEndian.PutUint32(ctx[0:4], (access<<16)|devType)
		binary.LittleEndian.PutUint32(ctx[4:8], major)
		binary.LittleEndian.PutUint32(ctx[8:12], minor)
		pc := 0
		for pc < len(raw)/8 {
			ins := raw[pc*8 : (pc+1)*8]
			op := ins[0]
			dst := ins[1] & 0x0f
			src := ins[1] >> 4
			off := int16(binary.LittleEndian.Uint16(ins[2:4]))
			imm := int32(binary.LittleEndian.Uint32(ins[4:8]))
			switch op {
			case 0xb7: // mov64 imm
				regs[dst] = uint64(int64(imm))
			case 0xbf: // mov64 reg
				regs[dst] = regs[src]
			case 0x61: // ldxw
				regs[dst] = uint64(binary.LittleEndian.Uint32(ctx[off : off+4]))
			case 0x57: // and64 imm
				regs[dst] &= uint64(int64(imm))
			case 0x77: // rsh64 imm
				regs[dst] >>= uint64(imm)
			case 0x15: // jeq imm
				if regs[dst] == uint64(int64(imm)) {
					pc += int(off)
				}
			case 0x55: // jne imm
				if regs[dst] != uint64(int64(imm)) {
					pc += int(off)
				}
			case 0x95: // exit
				return uint32(regs[0])
			default:
				t.Fatalf("unexpected opcode 0x%x at pc %d", op, pc)
			}
			pc++
		}
		t.Fatal("program did not exit")
		return 0
	}

	const (
		devBlock = 1
		devChar  = 2
		accRead  = 2
		accWrite = 4
		accMknod = 1
	)
	// Denied: all loop block devices (major 7, any minor, any access), /dev/loop-control (char 10:237), /dev/zfs (char 10:249), sda (block 8:0).
	for _, tc := range []struct {
		name                  string
		devType, access, M, m uint32
	}{
		{"loop0_read", devBlock, accRead, 7, 0},
		{"loop9_rw", devBlock, accRead | accWrite, 7, 9},
		{"loop_mknod", devBlock, accMknod, 7, 0},
		{"loop_control_rw", devChar, accRead | accWrite, 10, 237},
		{"loop_control_read", devChar, accRead, 10, 237},
		{"zfs_char", devChar, accRead | accWrite, 10, 249},
		{"disk_sda", devBlock, accRead, 8, 0},
		{"kmsg_char", devChar, accRead, 1, 11},
	} {
		if got := eval(tc.devType, tc.access, tc.M, tc.m); got != 0 {
			t.Fatalf("%s unexpectedly permitted (got %d)", tc.name, got)
		}
	}
	// Allowed: safe standard char devices (/dev/null 1:3, /dev/urandom 1:9, /dev/pts/4 136:4).
	for _, tc := range []struct {
		name                  string
		devType, access, M, m uint32
	}{
		{"null", devChar, accRead | accWrite, 1, 3},
		{"urandom", devChar, accRead, 1, 9},
		{"pts", devChar, accRead | accWrite, 136, 4},
	} {
		if got := eval(tc.devType, tc.access, tc.M, tc.m); got != 1 {
			t.Fatalf("%s unexpectedly denied (got %d)", tc.name, got)
		}
	}
}

func TestDirDaemonPinSpecValidation(t *testing.T) {
	valid := DirDaemonPinSpec{
		BirthID:       strings.Repeat("a", 64),
		CgroupPath:    "/sys/fs/cgroup/system.slice/garm-dir-owner.service",
		CgroupInode:   12345,
		PinPath:       "/sys/fs/bpf/garm-dir/dir-daemon-devices-" + strings.Repeat("a", 64),
		ProgramID:     7,
		LinkID:        9,
		ProgramSHA256: DirDaemonProgramSHA256(),
	}
	if !valid.Valid() {
		t.Fatal("valid pin spec rejected")
	}
	bad := valid
	bad.ProgramSHA256 = strings.Repeat("b", 64)
	if bad.Valid() {
		t.Fatal("mismatched program digest accepted")
	}
	bad = valid
	bad.PinPath = "/tmp/fake-pin"
	if bad.Valid() {
		t.Fatal("non-bpffs pin path accepted")
	}
}
