//go:build linux

package incussetup

import (
	"bytes"
	"encoding/json"
	"errors"

	"golang.org/x/sys/unix"
)

const bridgeDPKGWorkerRequestMax = 4096

var errBridgeDPKGWorkerRequest = errors.New("reviewed dpkg worker request unavailable")

// Exact values independently resolved by a future protected launch scope;
// this private data value is not authenticated by its type or by the codec.
// In particular it must never be constructed from untrusted wire or by
// asking the proposed worker's own descriptors to vouch for themselves.
type bridgeDPKGWorkerRequestExpected struct {
	binding     bridgeDPKGWorkerBinding
	nativeArch  string
	descriptors [6]bridgeDPKGDescriptorState
}

type bridgeDPKGWorkerRequestWire struct {
	Version     int                                      `json:"version"`
	Nonce       string                                   `json:"nonce"`
	ScopeSHA256 string                                   `json:"scope_sha256"`
	InputSHA256 string                                   `json:"input_sha256"`
	NativeArch  string                                   `json:"native_arch"`
	Descriptors [6]bridgeDPKGWorkerRequestDescriptorWire `json:"descriptors"`
}

type bridgeDPKGWorkerRequestDescriptorWire struct {
	Role     string `json:"role"`
	Device   uint64 `json:"device"`
	Inode    uint64 `json:"inode"`
	Links    uint64 `json:"links"`
	Mode     uint32 `json:"mode"`
	UID      uint32 `json:"uid"`
	GID      uint32 `json:"gid"`
	Size     int64  `json:"size"`
	MtimeSec int64  `json:"mtime_sec"`
	MtimeNS  int64  `json:"mtime_ns"`
	CtimeSec int64  `json:"ctime_sec"`
	CtimeNS  int64  `json:"ctime_ns"`
}

// Fixed role labels only, in the capture primitive's existing order. None
// can be interpreted here as paths, FD numbers, options, or commands.
func bridgeDPKGWorkerRequestRoles() [6]string {
	return [6]string{"frontend-lock", "database-lock", "trigger-lock", "status", "updates-dir", "unincorp"}
}

func encodeBridgeDPKGWorkerRequest(expected bridgeDPKGWorkerRequestExpected) ([]byte, error) {
	if !expected.binding.valid() || !bridgeInputNativeArchitecture(expected.nativeArch) {
		return nil, errBridgeDPKGWorkerRequest
	}
	w := bridgeDPKGWorkerRequestWire{
		Version: 1, Nonce: expected.binding.nonce, ScopeSHA256: expected.binding.scopeSHA256,
		InputSHA256: expected.binding.inputSHA256, NativeArch: expected.nativeArch,
	}
	for i, d := range expected.descriptors {
		kind := uint32(unix.S_IFREG)
		if i == 4 {
			kind = unix.S_IFDIR
		}
		if d.mode&unix.S_IFMT != kind || d.ino == 0 || d.links == 0 || d.size < 0 ||
			kind == unix.S_IFREG && d.links != 1 || d.dev != expected.descriptors[0].dev || d.uid != expected.descriptors[0].uid ||
			d.mtime.Nsec < 0 || d.mtime.Nsec >= 1000000000 || d.ctime.Nsec < 0 || d.ctime.Nsec >= 1000000000 {
			return nil, errBridgeDPKGWorkerRequest
		}
		for _, prior := range expected.descriptors[:i] {
			if prior.ino == d.ino {
				return nil, errBridgeDPKGWorkerRequest
			}
		}
		w.Descriptors[i] = bridgeDPKGWorkerRequestDescriptorWire{
			Role: bridgeDPKGWorkerRequestRoles()[i], Device: d.dev, Inode: d.ino, Links: d.links,
			Mode: d.mode, UID: d.uid, GID: d.gid, Size: d.size,
			MtimeSec: int64(d.mtime.Sec), MtimeNS: int64(d.mtime.Nsec), CtimeSec: int64(d.ctime.Sec), CtimeNS: int64(d.ctime.Nsec),
		}
	}
	line, err := json.Marshal(w)
	if err != nil || len(line) >= bridgeDPKGWorkerRequestMax {
		return nil, errBridgeDPKGWorkerRequest
	}
	return append(line, '\n'), nil
}

// Byte comparison is an exact canonical decode against the independently
// established expected request: it never learns any expected value from wire.
// A successful match is still only matching data, not a launch authorization,
// freshness proof, or authentication of the inherited descriptors or sender.
// A future caller must separately establish all those facts and one-use custody.
func matchBridgeDPKGWorkerRequest(raw []byte, expected bridgeDPKGWorkerRequestExpected) (bridgeDPKGWorkerRequestExpected, error) {
	if len(raw) == 0 || len(raw) > bridgeDPKGWorkerRequestMax {
		return bridgeDPKGWorkerRequestExpected{}, errBridgeDPKGWorkerRequest
	}
	want, err := encodeBridgeDPKGWorkerRequest(expected)
	if err != nil || !bytes.Equal(raw, want) {
		return bridgeDPKGWorkerRequestExpected{}, errBridgeDPKGWorkerRequest
	}
	return expected, nil
}
