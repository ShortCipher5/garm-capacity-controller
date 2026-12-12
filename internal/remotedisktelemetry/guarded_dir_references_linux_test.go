package remotedisktelemetry

import (
	"bytes"
	"errors"
	"fmt"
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

func TestVerifyNoSurvivingBackingReferencesFailClosedOnStatxAndMappings(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "backing.img")
	if err := os.WriteFile(target, make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(root, "unrelated.img")
	if err := os.WriteFile(other, make([]byte, 8192), 0600); err != nil {
		t.Fatal(err)
	}
	want := statxDirMountForTest(t, target)
	otherMount := statxDirMountForTest(t, other)

	buildProc := func(t *testing.T, linkTarget string, mapsBody string) string {
		t.Helper()
		proc := t.TempDir()
		fdDir := filepath.Join(proc, "4242", "fd")
		if err := os.MkdirAll(fdDir, 0755); err != nil {
			t.Fatal(err)
		}
		if linkTarget != "" {
			if err := os.Symlink(linkTarget, filepath.Join(fdDir, "3")); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(proc, "4242", "maps"), []byte(mapsBody), 0644); err != nil {
			t.Fatal(err)
		}
		return proc
	}

	cleanMaps := fmt.Sprintf(
		"7f0000000000-7f0000001000 rw-p 00000000 00:00 0 [heap]\n"+
			"7f0000001000-7f0000002000 r--p 00000000 %02x:%02x %d %s\n",
		otherMount.DeviceMajor, otherMount.DeviceMinor, otherMount.Inode, other,
	)

	t.Run("clean fd and clean maps pass", func(t *testing.T) {
		proc := buildProc(t, other, cleanMaps)
		if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); err != nil {
			t.Fatalf("expected clean scan to pass, got %v", err)
		}
	})

	t.Run("empty opened kernel thread tables pass", func(t *testing.T) {
		proc := buildProc(t, "", "")
		if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); err != nil {
			t.Fatalf("expected complete empty tables to pass, got %v", err)
		}
	})

	t.Run("successful open followed by failed Statx holds slot", func(t *testing.T) {
		proc := buildProc(t, other, cleanMaps)
		failStatx := func(int, *unix.Statx_t) error {
			return unix.EIO
		}
		if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, failStatx); !errors.Is(err, ErrGuardedDirObservation) {
			t.Fatalf("failed Statx after successful Openat2 must hold with ErrGuardedDirObservation, got %v", err)
		}
	})

	t.Run("successful open followed by incomplete Statx holds slot", func(t *testing.T) {
		proc := buildProc(t, other, cleanMaps)
		for _, tc := range []struct {
			name string
			mask uint32
		}{
			{"missing_ino", unix.STATX_TYPE},
			{"missing_type", unix.STATX_INO},
			{"empty_mask", 0},
		} {
			t.Run(tc.name, func(t *testing.T) {
				partialStatx := func(fd int, st *unix.Statx_t) error {
					if err := defaultBackingStatxFD(fd, st); err != nil {
						return err
					}
					st.Mask = tc.mask
					return nil
				}
				if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, partialStatx); !errors.Is(err, ErrGuardedDirObservation) {
					t.Fatalf("incomplete Statx (%s) must hold with ErrGuardedDirObservation, got %v", tc.name, err)
				}
			})
		}
	})

	t.Run("matching backing descriptor holds slot as busy", func(t *testing.T) {
		proc := buildProc(t, target, cleanMaps)
		if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("matching backing descriptor must return ErrGuardedDirBusy, got %v", err)
		}
	})

	t.Run("surviving mapping without open fd holds slot as busy", func(t *testing.T) {
		mappedBody := cleanMaps + fmt.Sprintf(
			"7f0000010000-7f0000012000 r--p 00000000 %02x:%02x %d %s (deleted)\n",
			want.DeviceMajor, want.DeviceMinor, want.Inode, target,
		)
		proc := buildProc(t, other, mappedBody)
		if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("surviving mapping in /proc/<pid>/maps must return ErrGuardedDirBusy, got %v", err)
		}
	})

	t.Run("malformed or unreadable or oversized maps holds slot", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			body string
		}{
			{"truncated_line", "7f0000000000-7f0000001000 r--p 00000000\n"},
			{"bad_dev_separator", "7f0000000000-7f0000001000 r--p 00000000 fd01 123\n"},
			{"bad_dev_hex", "7f0000000000-7f0000001000 r--p 00000000 zz:01 123\n"},
			{"bad_inode", "7f0000000000-7f0000001000 r--p 00000000 08:01 notanumber\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				proc := buildProc(t, other, tc.body)
				if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); !errors.Is(err, ErrGuardedDirObservation) {
					t.Fatalf("malformed maps (%s) must return ErrGuardedDirObservation, got %v", tc.name, err)
				}
			})
		}

		t.Run("unreadable_maps_file", func(t *testing.T) {
			proc := buildProc(t, other, cleanMaps)
			mapsPath := filepath.Join(proc, "4242", "maps")
			if err := os.Remove(mapsPath); err != nil {
				t.Fatal(err)
			}
			// Reading a directory returns EISDIR regardless of UID (even root).
			if err := os.Mkdir(mapsPath, 0755); err != nil {
				t.Fatal(err)
			}
			if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); !errors.Is(err, ErrGuardedDirObservation) {
				t.Fatalf("unreadable maps must return ErrGuardedDirObservation, got %v", err)
			}
		})

		t.Run("oversized_maps_file", func(t *testing.T) {
			line := []byte("7f0000000000-7f0000001000 rw-p 00000000 00:00 0 [anon]\n")
			repeat := (maxScanMapsBytes / len(line)) + 2
			proc := buildProc(t, other, string(bytes.Repeat(line, repeat)))
			if err := verifyNoSurvivingBackingReferencesWith(proc, 1, want, defaultBackingStatxFD); !errors.Is(err, ErrGuardedDirObservation) {
				t.Fatalf("oversized maps must return ErrGuardedDirObservation, got %v", err)
			}
		})
	})

	t.Run("real kernel mmap after close(fd) is detected via /proc/self/maps", func(t *testing.T) {
		fd, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		mapped, err := unix.Mmap(fd, 0, 4096, unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(fd)
			t.Fatal(err)
		}
		// Close the file descriptor while leaving the mapping live.
		if err := unix.Close(fd); err != nil {
			_ = unix.Munmap(mapped)
			t.Fatal(err)
		}
		err = scanPIDBackingMappings("/proc", os.Getpid(), want)
		unmapErr := unix.Munmap(mapped)
		if !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("live mmap after close(fd) must be detected as ErrGuardedDirBusy, got %v", err)
		}
		if unmapErr != nil {
			t.Fatal(unmapErr)
		}
		if err := scanPIDBackingMappings("/proc", os.Getpid(), want); err != nil {
			t.Fatalf("after munmap, /proc/self/maps should be clean, got %v", err)
		}
	})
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

	t.Run("surviving mmap after close(fd) holds the slot", func(t *testing.T) {
		heldFD, err := unix.Open(target, unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		mapped, err := unix.Mmap(heldFD, 0, 4096, unix.PROT_READ, unix.MAP_SHARED)
		if err != nil {
			_ = unix.Close(heldFD)
			t.Fatal(err)
		}
		_ = unix.Close(heldFD)
		defer unix.Munmap(mapped)
		if err := verifyNoSurvivingBackingReferences("/proc", foreignSelf, want); !errors.Is(err, ErrGuardedDirBusy) {
			t.Fatalf("surviving mmap after close(fd) must hold the slot, got %v", err)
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

func TestIdleBackingExcludesOnlyOwnedDescriptor(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "image")
	if err := os.WriteFile(target, []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	want := statxDirMountForTest(t, target)
	dir := filepath.Join(root, "75", "fd")
	if os.MkdirAll(dir, 0700) != nil || os.Symlink(target, filepath.Join(dir, "3")) != nil {
		t.Fatal("fixture descriptor")
	}
	check := func(owned int) error {
		return scanPIDBackingReferencesExcept(root, 75, want, defaultBackingStatxFD, owned)
	}
	if err := check(3); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(check(-1), ErrGuardedDirBusy) {
		t.Fatal("surviving descriptor ignored after close")
	}
	if err := os.Symlink(target, filepath.Join(dir, "4")); err != nil {
		t.Fatal(err)
	}
	if !errors.Is(check(3), ErrGuardedDirBusy) {
		t.Fatal("extra descriptor ignored")
	}
}
