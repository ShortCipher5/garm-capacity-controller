package incussetup

import (
	"bytes"
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
)

const (
	bridgeDPKGWorkerArtifactManifestMax = 1024
	bridgeDPKGWorkerArtifactMax         = 16 << 20
	bridgeDPKGWorkerArtifactRole        = "dpkg-diagnostic"
	bridgeDPKGWorkerArtifactName        = "capacity-dpkg-diagnostic"
	bridgeDPKGWorkerArtifactProtocol    = "garm-dpkg-worker-result/v1"
)

var errBridgeDPKGWorkerArtifact = errors.New("reviewed dpkg worker artifact unavailable")

type bridgeDPKGWorkerArtifactManifest struct {
	Version      int    `json:"version"`
	Role         string `json:"role"`
	Name         string `json:"name"`
	Platform     string `json:"platform"`
	SourceCommit string `json:"source_commit"`
	Protocol     string `json:"protocol"`
	Mode         string `json:"mode"`
	Size         int    `json:"size"`
	SHA256       string `json:"sha256"`
}

// This private value owns immutable verified bytes. It supplies no path,
// install, execution, descriptor, or package authority. The independently
// reviewed manifest digest and source commit are inputs, not learned from the
// artifact. The claimed build commit does not cryptographically prove a build.
type bridgeDPKGWorkerArtifact struct {
	manifestSHA256 string
	manifest       bridgeDPKGWorkerArtifactManifest
	exactBytes     string
}

func verifyBridgeDPKGWorkerArtifact(rawManifest, rawArtifact []byte, expectedManifestSHA256, expectedSourceCommit string) (bridgeDPKGWorkerArtifact, error) {
	var none bridgeDPKGWorkerArtifact
	if len(rawManifest) == 0 || len(rawManifest) > bridgeDPKGWorkerArtifactManifestMax ||
		len(rawArtifact) == 0 || len(rawArtifact) > bridgeDPKGWorkerArtifactMax ||
		!bridgeCanonicalSHA256(expectedManifestSHA256) || !bridgeDPKGWorkerSourceCommit(expectedSourceCommit) {
		return none, errBridgeDPKGWorkerArtifact
	}
	// Copy input before validating so later caller changes cannot alter the
	// accepted bytes. The caller must not concurrently mutate inputs during
	// this function, as with any Go slice-based decoder.
	manifestBytes := bytes.Clone(rawManifest)
	if !bridgeDPKGWorkerArtifactMatches(manifestBytes, expectedManifestSHA256) {
		return none, errBridgeDPKGWorkerArtifact
	}
	var manifest bridgeDPKGWorkerArtifactManifest
	if json.Unmarshal(manifestBytes, &manifest) != nil || manifest.Version != 1 ||
		manifest.Role != bridgeDPKGWorkerArtifactRole || manifest.Name != bridgeDPKGWorkerArtifactName ||
		manifest.Platform != "linux/amd64" || manifest.SourceCommit != expectedSourceCommit ||
		manifest.Protocol != bridgeDPKGWorkerArtifactProtocol || manifest.Mode != "0555" ||
		manifest.Size != len(rawArtifact) || !bridgeCanonicalSHA256(manifest.SHA256) {
		return none, errBridgeDPKGWorkerArtifact
	}
	canonical, err := json.Marshal(manifest)
	if err != nil || !bytes.Equal(append(canonical, '\n'), manifestBytes) {
		return none, errBridgeDPKGWorkerArtifact
	}
	artifact := bytes.Clone(rawArtifact)
	if !bridgeDPKGWorkerArtifactMatches(artifact, manifest.SHA256) || !bridgeDPKGWorkerStaticELF(artifact) {
		return none, errBridgeDPKGWorkerArtifact
	}
	return bridgeDPKGWorkerArtifact{manifestSHA256: expectedManifestSHA256, manifest: manifest, exactBytes: string(artifact)}, nil
}

func bridgeDPKGWorkerSourceCommit(commit string) bool {
	if len(commit) != 40 || commit == "0000000000000000000000000000000000000000" {
		return false
	}
	raw, err := hex.DecodeString(commit)
	return err == nil && hex.EncodeToString(raw) == commit
}

func bridgeDPKGWorkerArtifactMatches(raw []byte, pin string) bool {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == pin
}

// A conservative ELF envelope for this one role, not a generic ELF parser,
// executable qualification, or proof that the code obeys its diagnostic role.
// Program headers suffice; do not trust or parse section-table metadata.
func bridgeDPKGWorkerStaticELF(raw []byte) bool {
	const (
		header, program, maxPrograms = 64, 56, 128
		page                         = uint64(4096)
		userMin                      = uint64(64 << 10)
		userEnd                      = uint64(1<<47) - page // Linux x86 four-level TASK_SIZE_MAX, exclusive
		maxMappedSpan                = uint64(128 << 20)
	)
	if len(raw) < header || string(raw[:4]) != elf.ELFMAG ||
		raw[4] != byte(elf.ELFCLASS64) || raw[5] != byte(elf.ELFDATA2LSB) ||
		raw[6] != byte(elf.EV_CURRENT) || (raw[7] != byte(elf.ELFOSABI_NONE) && raw[7] != byte(elf.ELFOSABI_LINUX)) || raw[8] != 0 {
		return false
	}
	u16, u32, u64 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32, binary.LittleEndian.Uint64
	if u16(raw[16:]) != uint16(elf.ET_EXEC) || u16(raw[18:]) != uint16(elf.EM_X86_64) ||
		u32(raw[20:]) != uint32(elf.EV_CURRENT) || u32(raw[48:]) != 0 ||
		u16(raw[52:]) != header || u16(raw[54:]) != program {
		return false
	}
	entry, offset, count, size := u64(raw[24:]), u64(raw[32:]), uint64(u16(raw[56:])), uint64(len(raw))
	if entry < userMin || entry >= userEnd || offset < header || offset > size || count == 0 || count > maxPrograms || count > (size-offset)/program {
		return false
	}
	var firstPage, lastEnd uint64
	entryBacked := false
	for i := uint64(0); i < count; i++ {
		p := raw[offset+i*program:]
		kind, flags := elf.ProgType(u32(p)), elf.ProgFlag(u32(p[4:]))
		if kind == elf.PT_INTERP || kind == elf.PT_DYNAMIC || kind == elf.PT_SHLIB || kind == elf.PT_GNU_STACK && flags&elf.PF_X != 0 {
			return false
		}
		if kind != elf.PT_LOAD {
			continue
		}
		file, start, filesz, memsz, align := u64(p[8:]), u64(p[16:]), u64(p[32:]), u64(p[40:]), u64(p[48:])
		if flags & ^(elf.PF_R|elf.PF_W|elf.PF_X) != 0 || flags&(elf.PF_W|elf.PF_X) == (elf.PF_W|elf.PF_X) ||
			file > size || filesz > size-file || filesz > memsz || memsz == 0 ||
			start < userMin || start >= userEnd || memsz > userEnd-start ||
			file%page != start%page ||
			align > 1 && (align&(align-1) != 0 || file%align != start%align) {
			return false
		}
		// Linux maps the load in whole 4 KiB pages even if p_align is
		// zero or one. The upper VA check above makes round-up safe.
		mappedStart := start &^ (page - 1)
		mappedEnd := (start + memsz + page - 1) &^ (page - 1)
		// This role permits only ascending PT_LOAD page ranges with
		// bounded combined span, including holes and zero-fill pages.
		if lastEnd == 0 {
			firstPage = mappedStart
		}
		if mappedStart < lastEnd || mappedEnd-firstPage > maxMappedSpan {
			return false
		}
		lastEnd = mappedEnd
		if flags&(elf.PF_R|elf.PF_X) == (elf.PF_R|elf.PF_X) && entry >= start && entry-start < filesz {
			entryBacked = true
		}
	}
	return entryBacked
}

type bridgeDPKGWorkerDescriptorSlot struct {
	relativePath string
	readWrite    bool
	directory    bool
	zeroOffset   bool
}

// Fixed order only, returned by value. Does not accept, open or attest an FD,
// or establish same-admindir ancestry, ownership, native arch or process scope.
func bridgeDPKGWorkerDescriptorSchema() [6]bridgeDPKGWorkerDescriptorSlot {
	return [6]bridgeDPKGWorkerDescriptorSlot{
		{relativePath: "lock-frontend", readWrite: true},
		{relativePath: "lock", readWrite: true},
		{relativePath: "triggers/Lock", readWrite: true},
		{relativePath: "status"},
		{relativePath: "updates", directory: true, zeroOffset: true},
		{relativePath: "triggers/Unincorp"},
	}
}
