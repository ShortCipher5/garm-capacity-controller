package remotedisktelemetry

import (
	"errors"
	"testing"
	"unsafe"

	"golang.org/x/sys/unix"
)

func TestGuardedDirDMIoctlLayoutAndLinearTableValidation(t *testing.T) {
	if got := unsafe.Sizeof(dmIoctlHeader{}); got != dmIoctlSize {
		t.Fatalf("dmIoctlHeader size = %d, want %d", got, dmIoctlSize)
	}
	if got := unsafe.Sizeof(dmTargetSpec{}); got != dmTargetSize {
		t.Fatalf("dmTargetSpec size = %d, want %d", got, dmTargetSize)
	}

	buf := make([]byte, dmBufferSize)
	encodeDMHeader(buf, "garm-dir-alloc-1", "GARM-DIR-UUID-0001", dmStatusTableFlag, 1)
	if err := encodeLinearTarget(buf, 2097152, 7); err != nil {
		t.Fatalf("encodeLinearTarget failed: %v", err)
	}
	hdr, err := decodeDMHeader(buf)
	if err != nil {
		t.Fatalf("decodeDMHeader failed: %v", err)
	}
	if cString(hdr.Name[:]) != "garm-dir-alloc-1" || cString(hdr.UUID[:]) != "GARM-DIR-UUID-0001" {
		t.Fatalf("unexpected header name/uuid: %q / %q", cString(hdr.Name[:]), cString(hdr.UUID[:]))
	}
	if !validateLinearTable(buf, hdr, 2097152, 7) {
		t.Fatal("valid linear table rejected")
	}
	if validateLinearTable(buf, hdr, 2097152, 8) {
		t.Fatal("wrong loop index accepted")
	}
	if validateLinearTable(buf, hdr, 2097151, 7) {
		t.Fatal("wrong sector count accepted")
	}
	hdrTwo := hdr
	hdrTwo.TargetCount = 2
	if validateLinearTable(buf, hdrTwo, 2097152, 7) {
		t.Fatal("multi-target table accepted")
	}
	if !IsBusyError(ErrGuardedDirBusy) || !errors.Is(ErrGuardedDirBusy, ErrGuardedDirObservation) {
		t.Fatal("ErrGuardedDirBusy must wrap ErrGuardedDirObservation and satisfy IsBusyError")
	}
	if !IsBusyError(unix.EBUSY) || !IsBusyError(unix.EAGAIN) || IsBusyError(ErrGuardedDirIdentityMismatch) {
		t.Fatal("unexpected IsBusyError classification")
	}
}
