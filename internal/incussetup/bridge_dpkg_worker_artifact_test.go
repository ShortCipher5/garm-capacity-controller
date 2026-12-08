package incussetup

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const bridgeArtifactFixtureCommit = "0123456789abcdef0123456789abcdef01234567"

// Header bytes only; the fixture is not a reviewed executable and is never run.
func bridgeWorkerArtifactFixture() []byte {
	b := make([]byte, 256)
	copy(b, elf.ELFMAG)
	b[4], b[5], b[6] = byte(elf.ELFCLASS64), byte(elf.ELFDATA2LSB), byte(elf.EV_CURRENT)
	u16, u32, u64 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32, binary.LittleEndian.PutUint64
	u16(b[16:], uint16(elf.ET_EXEC))
	u16(b[18:], uint16(elf.EM_X86_64))
	u32(b[20:], uint32(elf.EV_CURRENT))
	u64(b[24:], 0x400080)
	u64(b[32:], 64)
	u16(b[52:], 64)
	u16(b[54:], 56)
	u16(b[56:], 1)
	u32(b[64:], uint32(elf.PT_LOAD))
	u32(b[68:], uint32(elf.PF_R|elf.PF_X))
	u64(b[80:], 0x400000)
	u64(b[96:], uint64(len(b)))
	u64(b[104:], uint64(len(b)))
	u64(b[112:], 4096)
	return b
}

func bridgeArtifactFixtureSHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func bridgeArtifactFixtureManifest(t *testing.T, raw []byte, edit func(*bridgeDPKGWorkerArtifactManifest)) []byte {
	t.Helper()
	m := bridgeDPKGWorkerArtifactManifest{
		Version: 1, Role: bridgeDPKGWorkerArtifactRole, Name: bridgeDPKGWorkerArtifactName,
		Platform: "linux/amd64", SourceCommit: bridgeArtifactFixtureCommit, Protocol: bridgeDPKGWorkerArtifactProtocol,
		Mode: "0555", Size: len(raw), SHA256: bridgeArtifactFixtureSHA(raw),
	}
	if edit != nil {
		edit(&m)
	}
	line, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return append(line, '\n')
}

func TestBridgeWorkerArtifactOwnsBoundedExactBytes(t *testing.T) {
	raw := bridgeWorkerArtifactFixture()
	line := bridgeArtifactFixtureManifest(t, raw, nil)
	artifact, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit)
	if err != nil || artifact.exactBytes != string(raw) || artifact.manifestSHA256 != bridgeArtifactFixtureSHA(line) {
		t.Fatalf("exact artifact refused: %v", err)
	}
	raw[0], line[0] = 0, 0
	if artifact.exactBytes[0] != '\x7f' || artifact.manifest.SourceCommit != bridgeArtifactFixtureCommit {
		t.Fatal("mutable input changed accepted artifact")
	}
}

func TestBridgeWorkerArtifactRefusesMismatchedOrNoncanonicalReview(t *testing.T) {
	raw := bridgeWorkerArtifactFixture()
	valid := bridgeArtifactFixtureManifest(t, raw, nil)
	for name, alter := range map[string]func(*bridgeDPKGWorkerArtifactManifest){
		"wrong role":       func(m *bridgeDPKGWorkerArtifactManifest) { m.Role = "runner" },
		"path selection":   func(m *bridgeDPKGWorkerArtifactManifest) { m.Name = "../capacity-dpkg-diagnostic" },
		"unknown platform": func(m *bridgeDPKGWorkerArtifactManifest) { m.Platform = "linux/arm64" },
		"wrong commit":     func(m *bridgeDPKGWorkerArtifactManifest) { m.SourceCommit = strings.Repeat("b", 40) },
		"wrong bytes":      func(m *bridgeDPKGWorkerArtifactManifest) { m.SHA256 = strings.Repeat("b", 64) },
		"unsafe mode":      func(m *bridgeDPKGWorkerArtifactManifest) { m.Mode = "4755" },
		"wrong size":       func(m *bridgeDPKGWorkerArtifactManifest) { m.Size++ },
		"wrong protocol":   func(m *bridgeDPKGWorkerArtifactManifest) { m.Protocol = "external" },
	} {
		t.Run(name, func(t *testing.T) {
			line := bridgeArtifactFixtureManifest(t, raw, alter)
			if v, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit); !errors.Is(err, errBridgeDPKGWorkerArtifact) || v != (bridgeDPKGWorkerArtifact{}) {
				t.Fatalf("wrong manifest accepted: %v", err)
			}
		})
	}
	for name, line := range map[string][]byte{
		"missing LF": valid[:len(valid)-1],
		"unknown":    []byte(strings.Replace(string(valid), `"version":1`, `"version":1,"extra":true`, 1)),
		"duplicate":  []byte(strings.Replace(string(valid), `"version":1`, `"version":1,"version":1`, 1)),
		"too long":   make([]byte, bridgeDPKGWorkerArtifactManifestMax+1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit); !errors.Is(err, errBridgeDPKGWorkerArtifact) {
				t.Fatalf("unqualified framing accepted: %v", err)
			}
		})
	}
	if _, err := verifyBridgeDPKGWorkerArtifact(valid, raw, strings.Repeat("e", 64), bridgeArtifactFixtureCommit); !errors.Is(err, errBridgeDPKGWorkerArtifact) {
		t.Fatalf("invalid independent pin accepted: %v", err)
	}
	if _, err := verifyBridgeDPKGWorkerArtifact(valid, make([]byte, bridgeDPKGWorkerArtifactMax+1), bridgeArtifactFixtureSHA(valid), bridgeArtifactFixtureCommit); !errors.Is(err, errBridgeDPKGWorkerArtifact) {
		t.Fatalf("overlimit input accepted: %v", err)
	}
}

// This second byte-disjoint segment can either map an independent page or
// replace the first load's entry page at a different file offset.
func bridgeWorkerArtifactSecondLoad(first []byte, start uint64) []byte {
	b := make([]byte, 0x1200)
	copy(b, first)
	u16, u32, u64 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32, binary.LittleEndian.PutUint64
	u16(b[56:], 2)
	u32(b[120:], uint32(elf.PT_LOAD))
	u32(b[124:], uint32(elf.PF_R))
	u64(b[128:], 0x1100)
	u64(b[136:], start)
	u64(b[152:], 1)
	u64(b[160:], 1)
	u64(b[168:], 1)
	return b
}

func TestBridgeWorkerArtifactAcceptsAnIndependentLoadPage(t *testing.T) {
	raw := bridgeWorkerArtifactSecondLoad(bridgeWorkerArtifactFixture(), 0x401100)
	line := bridgeArtifactFixtureManifest(t, raw, nil)
	if _, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit); err != nil {
		t.Fatalf("independent page refused: %v", err)
	}
}

func TestBridgeWorkerArtifactAcceptsAMappingEndingAtUserLimit(t *testing.T) {
	raw := bridgeWorkerArtifactFixture()
	start := uint64(1<<47) - 8192
	binary.LittleEndian.PutUint64(raw[24:], start+0x80)
	binary.LittleEndian.PutUint64(raw[80:], start)
	line := bridgeArtifactFixtureManifest(t, raw, nil)
	if _, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit); err != nil {
		t.Fatalf("mapping ending at exclusive user limit refused: %v", err)
	}
}

func TestBridgeWorkerArtifactRefusesOutsideStaticEnvelope(t *testing.T) {
	u16, u32, u64 := binary.LittleEndian.PutUint16, binary.LittleEndian.PutUint32, binary.LittleEndian.PutUint64
	for name, modify := range map[string]func([]byte) []byte{
		"truncated table":          func(b []byte) []byte { return b[:115] },
		"outside binary segment":   func(b []byte) []byte { u64(b[96:], 256+1); return b },
		"entry only in zero fill":  func(b []byte) []byte { u64(b[96:], 120); return b },
		"wraparound virtual range": func(b []byte) []byte { u64(b[104:], ^uint64(0)); return b },
		"far program header":       func(b []byte) []byte { u64(b[32:], ^uint64(0)); return b },
		"extended header count":    func(b []byte) []byte { u16(b[56:], 0xffff); return b },
		"wrong arch":               func(b []byte) []byte { u16(b[18:], uint16(elf.EM_AARCH64)); return b },
		"bad alignment":            func(b []byte) []byte { u64(b[112:], 3); return b },
		"writable executable":      func(b []byte) []byte { u32(b[68:], uint32(elf.PF_R|elf.PF_W|elf.PF_X)); return b },
		"interpreter":              func(b []byte) []byte { u16(b[56:], 2); u32(b[120:], uint32(elf.PT_INTERP)); return b },
		"dynamic":                  func(b []byte) []byte { u16(b[56:], 2); u32(b[120:], uint32(elf.PT_DYNAMIC)); return b },
		"exec stack": func(b []byte) []byte {
			u16(b[56:], 2)
			u32(b[120:], uint32(elf.PT_GNU_STACK))
			u32(b[124:], uint32(elf.PF_X))
			return b
		},
		"incongruent p_align zero":       func(b []byte) []byte { u64(b[80:], 0x400001); u64(b[112:], 0); return b },
		"incongruent p_align one":        func(b []byte) []byte { u64(b[80:], 0x400001); u64(b[112:], 1); return b },
		"byte-disjoint entry page remap": func(b []byte) []byte { return bridgeWorkerArtifactSecondLoad(b, 0x400100) },
		"positive user VA lower bound":   func(b []byte) []byte { u64(b[80:], 0); u64(b[24:], 0x80); return b },
		"low canonical VA upper bound":   func(b []byte) []byte { u64(b[80:], 1<<47); u64(b[24:], 1<<47+0x80); return b },
		"final canonical page reserved by Linux": func(b []byte) []byte {
			u64(b[80:], 1<<47-4096)
			u64(b[24:], 1<<47-4096+0x80)
			return b
		},
		"map end above user range": func(b []byte) []byte {
			u64(b[80:], 1<<47-8192)
			u64(b[24:], 1<<47-8192+0x80)
			u64(b[104:], 4096+1)
			return b
		},
		"oversized sparse mapped span": func(b []byte) []byte { return bridgeWorkerArtifactSecondLoad(b, 0x400000+(128<<20)+0x100) },
		"aliased load":                 func(b []byte) []byte { u16(b[56:], 2); copy(b[120:], b[64:120]); return b },
	} {
		t.Run(name, func(t *testing.T) {
			raw := modify(bridgeWorkerArtifactFixture())
			line := bridgeArtifactFixtureManifest(t, raw, nil)
			if _, err := verifyBridgeDPKGWorkerArtifact(line, raw, bridgeArtifactFixtureSHA(line), bridgeArtifactFixtureCommit); !errors.Is(err, errBridgeDPKGWorkerArtifact) {
				t.Fatalf("unqualified layout accepted: %v", err)
			}
		})
	}
}

func TestBridgeWorkerDescriptorSchemaNamesAndOwnershipBoundary(t *testing.T) {
	wantNames := [6]string{"lock-frontend", "lock", "triggers/Lock", "status", "updates", "triggers/Unincorp"}
	slots := bridgeDPKGWorkerDescriptorSchema()
	for i, s := range slots {
		if s.relativePath != wantNames[i] || s.readWrite != (i < 3) || s.directory != (i == 4) || s.zeroOffset != (i == 4) {
			t.Fatalf("wrong slot %d: %+v", i, s)
		}
	}
	slots[0].relativePath = "/substituted"
	if bridgeDPKGWorkerDescriptorSchema()[0].relativePath != wantNames[0] {
		t.Fatal("descriptor schema is mutable")
	}
}
