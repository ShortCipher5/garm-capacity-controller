//go:build linux

package nativecapsule

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
)

func TestMeasuredLaunchPinUsesOriginalDescriptor(t *testing.T) {
	path := filepath.Join(t.TempDir(), "host-launcher")
	original := []byte("\x7fELF original")
	replacement := []byte("\x7fELF replaced")
	if err := os.WriteFile(path, original, 0700); err != nil {
		t.Fatal(err)
	}
	held, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	digest := sha256.Sum256(original)
	want := hex.EncodeToString(digest[:])
	if got, err := measurePinnedDescriptor(held, want, 4096, true); err != nil || got != want {
		t.Fatalf("original measured pin = %q, %v", got, err)
	}
	// The file name now denotes different bytes, but the first descriptor
	// still pins the object that would be passed to the launch helper.
	if err := os.Rename(path, path+".original"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, replacement, 0700); err != nil {
		t.Fatal(err)
	}
	other, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if got, err := measurePinnedDescriptor(other, want, 4096, true); err != ErrCapsule || got != "" {
		t.Fatalf("different opened bytes produced the expected pin: %q, %v", got, err)
	}
	if got, err := measurePinnedDescriptor(held, want, 4096, true); err != nil || got != want {
		t.Fatalf("measurement followed replacement path: %q, %v", got, err)
	}
	if got, err := measurePinnedDescriptor(held, want, 1, true); err != ErrCapsule || got != "" {
		t.Fatalf("oversize descriptor produced a pin: %q, %v", got, err)
	}
	if err := os.WriteFile(path+".original", replacement, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := measurePinnedDescriptor(held, want, 4096, true); err != ErrCapsule || got != "" {
		t.Fatalf("changed bytes on the original descriptor produced a pin: %q, %v", got, err)
	}
	if err := held.Close(); err != nil {
		t.Fatal(err)
	}
	if got, err := measurePinnedDescriptor(held, want, 4096, true); err != ErrCapsule || got != "" {
		t.Fatalf("closed descriptor produced a pin: %q, %v", got, err)
	}
	if file, got, err := pinnedMeasured("relative", want, 4096, true); file != nil || got != "" || err != ErrCapsule {
		t.Fatalf("failed path preflight produced a pin: %q, %v", got, err)
	}
}
