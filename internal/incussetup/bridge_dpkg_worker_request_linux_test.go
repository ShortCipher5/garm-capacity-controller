//go:build linux

package incussetup

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func bridgeWorkerRequestFixture() bridgeDPKGWorkerRequestExpected {
	r := bridgeDPKGWorkerRequestExpected{
		binding:    bridgeDPKGWorkerBinding{nonce: strings.Repeat("a", 64), scopeSHA256: strings.Repeat("b", 64), inputSHA256: strings.Repeat("c", 64)},
		nativeArch: "amd64",
	}
	for i := range r.descriptors {
		r.descriptors[i] = bridgeDPKGDescriptorState{
			dev: 11, ino: (1 << 53) + uint64(i) + 1, links: 1, mode: unix.S_IFREG | 0600, uid: 71, gid: 79, size: 11,
			mtime: unix.Timespec{Sec: 3, Nsec: 7}, ctime: unix.Timespec{Sec: 4, Nsec: 8},
		}
	}
	r.descriptors[4].mode = unix.S_IFDIR | 0700
	r.descriptors[4].links = 2
	r.descriptors[5].size = 0
	return r
}

func TestBridgeDPKGWorkerRequestMatchesOnlyIndependentOrderedEvidence(t *testing.T) {
	reviewed := bridgeWorkerRequestFixture()
	raw, err := encodeBridgeDPKGWorkerRequest(reviewed)
	if err != nil || !bytes.HasSuffix(raw, []byte{'\n'}) || len(raw) > bridgeDPKGWorkerRequestMax {
		t.Fatalf("fixture could not encode: %q, %v", raw, err)
	}
	got, err := matchBridgeDPKGWorkerRequest(raw, reviewed)
	if err != nil || got != reviewed {
		t.Fatalf("exact reviewed fixture refused: %+v, %v", got, err)
	}
	if !bytes.Contains(raw, []byte(`"role":"frontend-lock","device":11,"inode":9007199254740993,"links":1`)) ||
		!bytes.Contains(raw, []byte(`"mtime_sec":3,"mtime_ns":7,"ctime_sec":4,"ctime_ns":8`)) {
		t.Fatalf("numeric evidence changed: %s", raw)
	}
	remaining := string(raw)
	for _, role := range []string{"frontend-lock", "database-lock", "trigger-lock", "status", "updates-dir", "unincorp"} {
		_, after, ok := strings.Cut(remaining, `"role":"`+role+`"`)
		if !ok {
			t.Fatalf("missing or unordered role %s", role)
		}
		remaining = after
	}
	got.descriptors[0].ino++
	raw[0] = 0
	if got == reviewed || reviewed.descriptors[0].ino != 9007199254740993 {
		t.Fatal("value copies do not have independent evidence")
	}
}

func TestBridgeDPKGWorkerRequestRefusesNoncanonicalWire(t *testing.T) {
	reviewed := bridgeWorkerRequestFixture()
	raw, err := encodeBridgeDPKGWorkerRequest(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	change := func(a, b string) []byte { return []byte(strings.Replace(string(raw), a, b, 1)) }
	for name, altered := range map[string][]byte{
		"empty":                    nil,
		"oversize":                 make([]byte, bridgeDPKGWorkerRequestMax+1),
		"missing LF":               raw[:len(raw)-1],
		"trailing whitespace":      append(bytes.Clone(raw), ' '),
		"second request":           append(bytes.Clone(raw), raw...),
		"missing descriptor array": change(`"descriptors":[`, `"descriptor":[`),
		"additional path":          change(`"version":1,`, `"version":1,"path":"/var/lib/dpkg",`),
		"duplicate field":          change(`"version":1,`, `"version":1,"version":1,`),
		"unknown role or path":     change(`"role":"status"`, `"role":"../status"`),
		"substituted role":         change(`"role":"status"`, `"role":"unincorp"`),
		"numeric rounded":          change("9007199254740993", "9007199254740992"),
		"fractional formatting":    change("9007199254740993", "9007199254740993.0"),
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := matchBridgeDPKGWorkerRequest(altered, reviewed); !errors.Is(err, errBridgeDPKGWorkerRequest) || got != (bridgeDPKGWorkerRequestExpected{}) {
				t.Fatalf("nonexact wire matched: %+v, %v", got, err)
			}
		})
	}
}

func TestBridgeDPKGWorkerRequestRefusesSubstitutedOrUnqualifiedExpected(t *testing.T) {
	reviewed := bridgeWorkerRequestFixture()
	raw, err := encodeBridgeDPKGWorkerRequest(reviewed)
	if err != nil {
		t.Fatal(err)
	}
	for name, edit := range map[string]func(*bridgeDPKGWorkerRequestExpected){
		"nonce":                 func(x *bridgeDPKGWorkerRequestExpected) { x.binding.nonce = strings.Repeat("d", 64) },
		"scope":                 func(x *bridgeDPKGWorkerRequestExpected) { x.binding.scopeSHA256 = strings.Repeat("d", 64) },
		"input":                 func(x *bridgeDPKGWorkerRequestExpected) { x.binding.inputSHA256 = strings.Repeat("d", 64) },
		"different native arch": func(x *bridgeDPKGWorkerRequestExpected) { x.nativeArch = "arm64" },
		"wrong order": func(x *bridgeDPKGWorkerRequestExpected) {
			x.descriptors[0], x.descriptors[1] = x.descriptors[1], x.descriptors[0]
		},
		"another inode": func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[0].ino += 10 },
		"another gid":   func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[0].gid++ },
		"changed ctime": func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[0].ctime.Nsec++ },
		"changed size":  func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[3].size++ },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := reviewed
			edit(&candidate)
			if _, err := encodeBridgeDPKGWorkerRequest(candidate); err != nil {
				t.Fatalf("valid other scope did not encode: %v", err)
			}
			if got, err := matchBridgeDPKGWorkerRequest(raw, candidate); !errors.Is(err, errBridgeDPKGWorkerRequest) || got != (bridgeDPKGWorkerRequestExpected{}) {
				t.Fatalf("substituted scope matched: %+v, %v", got, err)
			}
		})
	}
	for name, edit := range map[string]func(*bridgeDPKGWorkerRequestExpected){
		"missing binding":      func(x *bridgeDPKGWorkerRequestExpected) { x.binding = bridgeDPKGWorkerBinding{} },
		"not concrete arch":    func(x *bridgeDPKGWorkerRequestExpected) { x.nativeArch = "native" },
		"duplicate inode":      func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[1].ino = x.descriptors[0].ino },
		"unexpected device":    func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[1].dev++ },
		"unexpected owner uid": func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[1].uid++ },
		"regular hard links":   func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[0].links = 2 },
		"status is directory":  func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[3].mode = unix.S_IFDIR | 0700 },
		"updates is regular":   func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[4].mode = unix.S_IFREG | 0600 },
		"nanoseconds at 1e9":   func(x *bridgeDPKGWorkerRequestExpected) { x.descriptors[1].mtime.Nsec = 1000000000 },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := reviewed
			edit(&candidate)
			if got, err := encodeBridgeDPKGWorkerRequest(candidate); !errors.Is(err, errBridgeDPKGWorkerRequest) || got != nil {
				t.Fatalf("unqualified evidence encoded: %q, %v", got, err)
			}
		})
	}
}
