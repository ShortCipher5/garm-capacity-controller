//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const bridgeWorkerRoundTripStatus = "Package: dnsmasq-base\nArchitecture: amd64\nStatus: install ok installed\nVersion: 2.91-1\n\n"

// The fixture's trusted preparation is entirely local to a test directory.
// Snapshot the six expected identities through separate files before opening
// the worker descriptions. These expected values are not learned from the
// request bytes or the six worker files, and no observer remains open while
// the worker's process-owned POSIX lock inspection runs.
func bridgeWorkerRoundTripPrepare(t *testing.T) (bridgeDPKGWorkerRequestExpected, bridgeDPKGWorkerCaptureSet) {
	t.Helper()
	base := t.TempDir()
	if err := os.Mkdir(filepath.Join(base, "triggers"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(base, "updates"), 0700); err != nil {
		t.Fatal(err)
	}
	roles := [6]struct {
		path, data string
		flags      int
		dir        bool
	}{
		{path: "lock-frontend", flags: os.O_RDWR},
		{path: "lock", flags: os.O_RDWR},
		{path: "triggers/Lock", flags: os.O_RDWR},
		{path: "status", data: bridgeWorkerRoundTripStatus, flags: os.O_RDONLY},
		{path: "updates", flags: os.O_RDONLY, dir: true},
		{path: "triggers/Unincorp", flags: os.O_RDONLY},
	}
	expected := bridgeDPKGWorkerRequestExpected{
		binding:    bridgeDPKGWorkerBinding{nonce: strings.Repeat("a", 64), scopeSHA256: strings.Repeat("b", 64), inputSHA256: strings.Repeat("c", 64)},
		nativeArch: "amd64",
	}
	var held [6]*os.File
	for i, role := range roles {
		path := filepath.Join(base, role.path)
		if !role.dir {
			if err := os.WriteFile(path, []byte(role.data), 0600); err != nil {
				t.Fatal(err)
			}
		}
		observed, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		snapshot, statErr := bridgeDPKGStat(observed)
		closeErr := observed.Close()
		if statErr != nil || closeErr != nil {
			t.Fatalf("cannot independently prepare role %d: %v / %v", i, statErr, closeErr)
		}
		expected.descriptors[i] = snapshot
		worker, err := os.OpenFile(path, role.flags, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = worker.Close() })
		held[i] = worker
	}
	return expected, bridgeWorkerRoundTripCaptureSet(held, expected)
}

// Test glue demonstrates exact role mapping without exporting or endorsing
// a mapper for real inherited handles. Actual launcher custody is absent.
func bridgeWorkerRoundTripCaptureSet(held [6]*os.File, reviewed bridgeDPKGWorkerRequestExpected) bridgeDPKGWorkerCaptureSet {
	var refs [6]bridgeDPKGWorkerLockRef
	for i, f := range held {
		refs[i] = bridgeDPKGWorkerLockRef{file: f, expected: reviewed.descriptors[i]}
	}
	return bridgeDPKGWorkerCaptureSet{
		locks:  bridgeDPKGWorkerLockSet{frontend: refs[0], database: refs[1], triggers: refs[2]},
		status: refs[3], updates: refs[4], unincorp: refs[5],
	}
}

func TestBridgeDPKGWorkerDescriptorOnlyRoundTrip(t *testing.T) {
	for _, name := range []string{"success", "independent request disagrees", "swapped held role after valid match"} {
		t.Run(name, func(t *testing.T) {
			expected, original := bridgeWorkerRoundTripPrepare(t)
			request, err := encodeBridgeDPKGWorkerRequest(expected)
			if err != nil {
				t.Fatal(err)
			}
			staged, err := stageBridgeDPKGWorkerRequest(request, expected)
			if errors.Is(err, errBridgeDPKGWorkerRequestKernel) {
				t.Skip("Linux kernel lacks required non-executable memfd")
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := staged.close(); err != nil {
					t.Error(err)
				}
			}()
			reader, err := staged.take()
			if err != nil {
				t.Fatal(err)
			}
			recipient := expected
			if name == "independent request disagrees" {
				recipient.binding.nonce = strings.Repeat("d", 64)
			}
			matched, err := consumeBridgeDPKGWorkerRequest(reader, recipient)
			if _, closeErr := reader.Stat(); !errors.Is(closeErr, os.ErrClosed) {
				t.Fatalf("request reader was not consumed: %v", closeErr)
			}
			if name == "independent request disagrees" {
				if !errors.Is(err, errBridgeDPKGWorkerRequest) || matched != (bridgeDPKGWorkerRequestExpected{}) {
					t.Fatalf("substituted recipient request survived: %+v, %v", matched, err)
				}
				return
			}
			if err != nil || matched != expected {
				t.Fatalf("request was not matched against recipient expectation: %+v, %v", matched, err)
			}
			held := [6]*os.File{original.locks.frontend.file, original.locks.database.file, original.locks.triggers.file,
				original.status.file, original.updates.file, original.unincorp.file}
			if name == "swapped held role after valid match" {
				// The incoming reader is a real different regular file with
				// the same valid content, not an invalid fd or forged state.
				replacement := filepath.Join(t.TempDir(), "different-status")
				if err := os.WriteFile(replacement, []byte(bridgeWorkerRoundTripStatus), 0600); err != nil {
					t.Fatal(err)
				}
				f, err := os.OpenFile(replacement, os.O_RDONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = f.Close() })
				held[3] = f
			}
			set := bridgeWorkerRoundTripCaptureSet(held, matched)
			capture, err := captureBridgeDPKGWorkerCandidate(context.Background(), set, matched.nativeArch)
			bridgeCaptureAssertClosed(t, set)
			if name == "swapped held role after valid match" {
				if !errors.Is(err, errBridgeDPKGWorkerCapture) || capture != (bridgeDPKGWorkerCapture{}) {
					t.Fatalf("valid request laundered wrong descriptor: %+v, %v", capture, err)
				}
				if raw, encodeErr := encodeBridgeDPKGWorkerResult(matched.binding, capture); encodeErr == nil || raw != nil {
					t.Fatalf("refused capture produced result bytes: %q, %v", raw, encodeErr)
				}
				return
			}
			statusHash := sha256.Sum256([]byte(bridgeWorkerRoundTripStatus))
			wantCapture := bridgeDPKGWorkerCapture{statusSHA256: statusHash, packageRow: bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: "2.91-1"}}
			if err != nil || capture != wantCapture {
				t.Fatalf("exact descriptor capture failed: %+v, %v", capture, err)
			}
			result, err := encodeBridgeDPKGWorkerResult(matched.binding, capture)
			want := fmt.Sprintf(`{"version":1,"nonce":"%s","scope_sha256":"%s","input_sha256":"%s","status_sha256":"%x","package_state":"installed","package_version":"2.91-1"}`+"\n",
				expected.binding.nonce, expected.binding.scopeSHA256, expected.binding.inputSHA256, statusHash)
			if err != nil || !bytes.Equal(result, []byte(want)) {
				t.Fatalf("canonical diagnostic result mismatch: %q, %v", result, err)
			}
			// Reaching result bytes does not prove actual child exit or
			// authorize #723's supervisor acceptance.
		})
	}
}
