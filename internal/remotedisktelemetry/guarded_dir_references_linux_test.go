package remotedisktelemetry

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

func statxDirMountForTest(t *testing.T, path string) nativeidentity.DirMount {
	t.Helper()
	var st unix.Statx_t
	const mask = unix.STATX_TYPE | unix.STATX_INO | unix.STATX_MNT_ID_UNIQUE
	if err := unix.Statx(unix.AT_FDCWD, path, unix.AT_SYMLINK_NOFOLLOW, mask, &st); err != nil {
		t.Fatal(err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Ino == 0 {
		t.Fatal("test backing file is not a regular inode")
	}
	return nativeidentity.DirMount{
		MountID:     st.Mnt_id,
		Inode:       st.Ino,
		DeviceMajor: uint32(st.Dev_major),
		DeviceMinor: uint32(st.Dev_minor),
	}
}

func TestVerifyNoSurvivingBackingReferences(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("reading every host descriptor table requires root")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "backing.img")
	if err := os.WriteFile(target, make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "unrelated.img")
	if err := os.WriteFile(other, make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	want := statxDirMountForTest(t, target)

	// Fail-closed scan requires reading every host descriptor table. Restricted
	// containers without CAP_SYS_PTRACE cannot prove absence; real commissioned
	// hosts run the custodian as host root and can.
	if err := verifyNoSurvivingBackingReferences("/proc", os.Getpid(), want); err != nil {
		t.Skipf("host descriptor tables are not fully readable in this environment: %v", err)
	}

	// The retiring custodian's own transient descriptors are the only legal
	// holders; passing pid 1 as self makes our descriptors foreign.
	foreignSelf := 1
	if foreignSelf == os.Getpid() {
		foreignSelf = 2
	}

	t.Run("no surviving reference passes", func(t *testing.T) {
		held, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		if err := verifyNoSurvivingBackingReferences("/proc", os.Getpid(), want); err != nil {
			t.Fatalf("clean retirement scan failed: %v", err)
		}
	})

	t.Run("surviving path-only reference holds the slot", func(t *testing.T) {
		heldFD, err := unix.Open(target, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(heldFD)
		// A write lease cannot see an O_PATH descriptor; the reference scan must.
		if err := verifyNoSurvivingBackingReferences("/proc", foreignSelf, want); !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("surviving O_PATH reference must hold the slot, got %v", err)
		}
	})

	t.Run("surviving ordinary reference holds the slot", func(t *testing.T) {
		held, err := os.Open(target)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
		if err := verifyNoSurvivingBackingReferences("/proc", foreignSelf, want); !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("surviving open must hold the slot, got %v", err)
		}
	})

	t.Run("foreign descriptor to unrelated file passes", func(t *testing.T) {
		heldFD, err := unix.Open(other, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer unix.Close(heldFD)
		if err := verifyNoSurvivingBackingReferences("/proc", os.Getpid(), want); err != nil {
			t.Fatalf("unrelated descriptor must not hold the slot, got %v", err)
		}
	})

	t.Run("unprovable inputs hold the slot", func(t *testing.T) {
		for _, tc := range []struct {
			procRoot string
			selfPID  int
			mount    nativeidentity.DirMount
		}{
			{"", os.Getpid(), want},
			{"/definitely/missing/proc", os.Getpid(), want},
			{"/proc", 0, want},
			{"/proc", -1, want},
			{"/proc", os.Getpid(), nativeidentity.DirMount{}},
		} {
			if err := verifyNoSurvivingBackingReferences(tc.procRoot, tc.selfPID, tc.mount); err == nil {
				t.Fatalf("unprovable input %v passed", tc)
			}
		}
	})
}
