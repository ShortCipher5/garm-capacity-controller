//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func localMonitorFixture(t *testing.T) (localTier2MonitorSource, Tier2MonitorTarget, string) {
	t.Helper()
	now := time.Now()
	target, _, _ := monitorFixture(now)
	base := t.TempDir()
	artifact := filepath.Join(base, localTier2CollectorPath)
	if err := os.MkdirAll(filepath.Dir(artifact), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(base, "etc"), 0755); err != nil {
		t.Fatal(err)
	}
	binary := []byte("harmless synthetic collector contents; do not execute")
	machine := []byte("fixture-machine-id\n")
	if err := os.WriteFile(artifact, binary, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(artifact, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "etc/machine-id"), machine, 0644); err != nil {
		t.Fatal(err)
	}
	target.ArtifactSHA256 = fmt.Sprintf("%x", sha256.Sum256(binary))
	target.MachineIDSHA256 = fmt.Sprintf("%x", sha256.Sum256(machine))
	fd, err := unix.Open(base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	probe := localTier2MonitorSource{root: fd, owner: uint32(os.Getuid()), clock: func() time.Time { return now },
		readBoot: func() (string, error) { return target.BootID, nil }}
	return probe, target, artifact
}

func TestLocalTier2MonitorPresenceDoesNotClaimHealthOrAbsence(t *testing.T) {
	probe, target, artifact := localMonitorFixture(t)
	sources := Tier2MonitorSources{Inventory: probe.inspect}
	row, err := probe.inspect(context.Background(), target)
	if err != nil || !row.Installed || row.ActivationKnown || row.Complete || row.ArtifactSHA256 != target.ArtifactSHA256 {
		t.Fatalf("inventory got %+v, %v", row, err)
	}
	if got := inspectTier2Monitor(context.Background(), target, sources, probe.clock); got.State != Tier2MonitorHealthUnknown {
		t.Fatalf("file existence not health: %+v", got)
	}
	if err := os.WriteFile(artifact, []byte("different artifact"), 0755); err != nil {
		t.Fatal(err)
	}
	if got := inspectTier2Monitor(context.Background(), target, sources, probe.clock); got.State != Tier2MonitorMismatch {
		t.Fatalf("wrong binary should not be adopted: %+v", got)
	}
	if err := os.Remove(artifact); err != nil {
		t.Fatal(err)
	}
	if got := inspectTier2Monitor(context.Background(), target, sources, probe.clock); got.State != Tier2MonitorUnknown {
		t.Fatalf("one absent path not complete absence: %+v", got)
	}
}

func TestLocalTier2MonitorRefusesOtherMachineBootOrUnprotectedFilesystem(t *testing.T) {
	for _, name := range []string{"remote machine", "boot changes", "writable ancestor", "symlink", "device-like FIFO", "hardlink", "not executable", "canceled"} {
		t.Run(name, func(t *testing.T) {
			probe, target, artifact := localMonitorFixture(t)
			ctx := context.Background()
			switch name {
			case "remote machine":
				target.MachineIDSHA256 = fmt.Sprintf("%x", sha256.Sum256([]byte("someone else")))
			case "boot changes":
				reads := 0
				probe.readBoot = func() (string, error) {
					reads++
					if reads > 1 {
						return "0832bd77-2000-4000-8000-cecf31bbab11", nil
					}
					return target.BootID, nil
				}
			case "writable ancestor":
				if err := os.Chmod(filepath.Dir(artifact), 0777); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Rename(artifact, artifact+".other"); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(artifact+".other", artifact); err != nil {
					t.Fatal(err)
				}
			case "device-like FIFO":
				if err := os.Remove(artifact); err != nil {
					t.Fatal(err)
				}
				if err := unix.Mkfifo(artifact, 0755); err != nil {
					t.Fatal(err)
				}
			case "hardlink":
				if err := os.Link(artifact, artifact+".other"); err != nil {
					t.Fatal(err)
				}
			case "not executable":
				if err := os.Chmod(artifact, 0644); err != nil {
					t.Fatal(err)
				}
			case "canceled":
				bounded, cancel := context.WithCancel(ctx)
				cancel()
				ctx = bounded
			}
			observed, err := probe.inspect(ctx, target)
			if err == nil || observed != (Tier2MonitorInventory{}) {
				t.Fatalf("expected unavailable: %+v %v", observed, err)
			}
		})
	}
	_, target, _ := localMonitorFixture(t)
	inventory, err := NewLocalTier2PressureCollectorObserver(target)
	if err != nil {
		t.Fatal(err)
	}
	target.HostID = "other-lookup"
	if _, err = inventory(context.Background(), target); err == nil {
		t.Fatal("same machine names must not permit an alias")
	}
}
