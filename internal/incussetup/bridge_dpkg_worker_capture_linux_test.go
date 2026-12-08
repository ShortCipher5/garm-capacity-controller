//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func bridgeCaptureFixture(t *testing.T, status, unincorp string, pending bool) bridgeDPKGWorkerCaptureSet {
	t.Helper()
	base := t.TempDir()
	ref := func(name string, data string, flags int) bridgeDPKGWorkerLockRef {
		t.Helper()
		path := filepath.Join(base, name)
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, flags, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		state, err := bridgeDPKGStat(f)
		if err != nil {
			t.Fatal(err)
		}
		return bridgeDPKGWorkerLockRef{file: f, expected: state}
	}
	path := filepath.Join(base, "updates")
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	if pending {
		if err := os.WriteFile(filepath.Join(path, "0000"), []byte("pending"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dir.Close() })
	state, err := bridgeDPKGStat(dir)
	if err != nil {
		t.Fatal(err)
	}
	return bridgeDPKGWorkerCaptureSet{
		locks: bridgeDPKGWorkerLockSet{
			frontend: ref("lock-frontend", "", os.O_RDWR),
			database: ref("lock", "", os.O_RDWR),
			triggers: ref("fixture-trigger-lock", "", os.O_RDWR),
		},
		status:   ref("status", status, os.O_RDONLY),
		updates:  bridgeDPKGWorkerLockRef{file: dir, expected: state},
		unincorp: ref("fixture-unincorp", unincorp, os.O_RDONLY),
	}
}

func bridgeCaptureAssertClosed(t *testing.T, set bridgeDPKGWorkerCaptureSet) {
	t.Helper()
	for _, ref := range [...]bridgeDPKGWorkerLockRef{set.locks.frontend, set.locks.database, set.locks.triggers, set.status, set.updates, set.unincorp} {
		if _, err := ref.file.Stat(); !errors.Is(err, os.ErrClosed) {
			t.Errorf("owned descriptor did not close: %v", err)
		}
	}
}

func TestBridgeDPKGWorkerCaptureReturnsDigestAndRowAfterClose(t *testing.T) {
	raw := "Package: dnsmasq-base\nArchitecture: amd64\nStatus: install ok installed\nVersion: 2.91-1\n\n"
	set := bridgeCaptureFixture(t, raw, "", false)
	got, err := captureBridgeDPKGWorkerCandidate(context.Background(), set, "amd64")
	want := bridgeDPKGWorkerCapture{statusSHA256: sha256.Sum256([]byte(raw)),
		packageRow: bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: "2.91-1"}}
	if err != nil || got != want {
		t.Fatalf("got %+v, %v; want diagnostic %+v", got, err, want)
	}
	bridgeCaptureAssertClosed(t, set)
}

func TestBridgeDPKGWorkerCaptureRefusesWithoutPartialDiagnostic(t *testing.T) {
	raw := "Package: dnsmasq-base\nArchitecture: amd64\nStatus: install ok installed\nVersion: 2.91-1\n\n"
	for _, tc := range []string{"pending updates", "pending triggers", "nonempty unincorp", "stale status identity",
		"reused cursor", "foreign arch", "canceled", "same lock identity"} {
		t.Run(tc, func(t *testing.T) {
			status := raw
			if tc == "pending triggers" {
				status = raw[:len(raw)-1] + "Triggers-Pending: dnsmasq\n\n"
			}
			unincorp := ""
			if tc == "nonempty unincorp" {
				unincorp = "dnsmasq"
			}
			set := bridgeCaptureFixture(t, status, unincorp, tc == "pending updates")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			arch := "amd64"
			switch tc {
			case "stale status identity":
				set.status.expected.ctime.Nsec++
			case "reused cursor":
				var buf [4096]byte
				if n, err := unix.Getdents(int(set.updates.file.Fd()), buf[:]); err != nil || n == 0 {
					t.Fatalf("could not advance fixture cursor: %d, %v", n, err)
				}
			case "foreign arch":
				arch = "any"
			case "same lock identity":
				set.locks.database.expected = set.locks.frontend.expected
			case "canceled":
				cancel()
			}
			got, err := captureBridgeDPKGWorkerCandidate(ctx, set, arch)
			if err == nil || errors.Is(err, errBridgeDPKGWorkerMustExit) != (tc == "same lock identity") || got != (bridgeDPKGWorkerCapture{}) {
				t.Fatalf("refusal produced a diagnostic or wrong terminal ownership status: %+v, %v", got, err)
			}
			bridgeCaptureAssertClosed(t, set)
		})
	}
}

func TestBridgeDPKGWorkerCaptureScrubsOnCleanupFailure(t *testing.T) {
	raw := "Package: xz-utils\nArchitecture: amd64\nStatus: install ok installed\nVersion: 1.0-1\n\n"
	set := bridgeCaptureFixture(t, raw, "", false)
	var closed []*os.File
	got, err := captureBridgeDPKGWithClose(context.Background(), set, "amd64", func(file *os.File) error {
		closed = append(closed, file)
		err := file.Close()
		if file == set.updates.file {
			return errors.Join(err, errors.New("fixture close failure"))
		}
		return err
	})
	if !errors.Is(err, errBridgeDPKGWorkerCapture) || !errors.Is(err, errBridgeDPKGWorkerMustExit) || got != (bridgeDPKGWorkerCapture{}) || len(closed) != 6 {
		t.Fatalf("cleanup failure returned a diagnostic or skipped closes: %+v, %v, %d", got, err, len(closed))
	}
	bridgeCaptureAssertClosed(t, set)
}

func TestBridgeDPKGWorkerDuplicateNumericFDIsTerminal(t *testing.T) {
	const childMarker = "GARM_DPKG_DUPLICATE_FD_TEST_CHILD"
	if os.Getenv(childMarker) == "1" {
		raw := "Package: xz-utils\nArchitecture: amd64\nStatus: install ok installed\nVersion: 1.0-1\n\n"
		set := bridgeCaptureFixture(t, raw, "", false)
		fd := set.locks.frontend.file.Fd()
		// Never do this in a continuing process: both wrappers own the same
		// numeric FD. Keep both until process exit; do not close either.
		set.locks.database.file = os.NewFile(fd, "duplicate-fixture-owner")
		got, err := captureBridgeDPKGWorkerCandidate(context.Background(), set, "amd64")
		if got != (bridgeDPKGWorkerCapture{}) || !errors.Is(err, errBridgeDPKGWorkerMustExit) {
			os.Exit(2)
		}
		if _, fdErr := unix.FcntlInt(fd, unix.F_GETFD, 0); fdErr != nil {
			os.Exit(3) // ambiguous FD must have been quarantined, not closed
		}
		runtime.KeepAlive(err)
		os.Exit(77) // return no test-runner or application work after quarantine
	}
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBin, "-test.run=^TestBridgeDPKGWorkerDuplicateNumericFDIsTerminal$")
	cmd.Env = []string{childMarker + "=1", "TMPDIR=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 77 || ctx.Err() != nil {
		t.Fatalf("duplicate owning wrappers did not quarantine in disposable child: %v, %s", err, out)
	}
}
