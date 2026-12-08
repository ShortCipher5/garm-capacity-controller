package hostinventory

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"golang.org/x/sys/unix"
)

func heldPressureFixturePin() PressureProcPin {
	return PressureProcPin{
		Mount:  PressureProcMount{UniqueMountID: 73, RootInode: 2, DeviceMinor: 22},
		BootID: pressureCommandFixtureBoot,
	}
}

func TestHeldPressureMountRequiresActualUniqueProcMountRoot(t *testing.T) {
	pin := heldPressureFixturePin()
	st := unix.Statx_t{
		Mask: heldPressureMountMask, Mode: unix.S_IFDIR, Ino: pin.Mount.RootInode,
		Mnt_id: pin.Mount.UniqueMountID, Dev_minor: pin.Mount.DeviceMinor,
		Attributes_mask: unix.STATX_ATTR_MOUNT_ROOT, Attributes: unix.STATX_ATTR_MOUNT_ROOT,
	}
	fs := unix.Statfs_t{Type: unix.PROC_SUPER_MAGIC}
	if got, ok := heldPressureMountFromStat(st, fs); !ok || got != pin.Mount {
		t.Fatalf("exact kernel tuple refused: %+v %v", got, ok)
	}
	for _, change := range []struct {
		name string
		act  func(*unix.Statx_t, *unix.Statfs_t)
	}{
		{"old mount ID only", func(s *unix.Statx_t, _ *unix.Statfs_t) {
			s.Mask = (s.Mask &^ unix.STATX_MNT_ID_UNIQUE) | unix.STATX_MNT_ID
		}},
		{"unknown mount-root attribute", func(s *unix.Statx_t, _ *unix.Statfs_t) { s.Attributes_mask = 0 }},
		{"subdirectory", func(s *unix.Statx_t, _ *unix.Statfs_t) { s.Attributes = 0 }},
		{"ordinary file", func(s *unix.Statx_t, _ *unix.Statfs_t) { s.Mode = unix.S_IFREG }},
		{"unset mount ID", func(s *unix.Statx_t, _ *unix.Statfs_t) { s.Mnt_id = 0 }},
		{"unset root inode", func(s *unix.Statx_t, _ *unix.Statfs_t) { s.Ino = 0 }},
		{"non-proc superblock", func(_ *unix.Statx_t, f *unix.Statfs_t) { f.Type = unix.TMPFS_MAGIC }},
	} {
		t.Run(change.name, func(t *testing.T) {
			s, f := st, fs
			change.act(&s, &f)
			if got, ok := heldPressureMountFromStat(s, f); ok || got != (PressureProcMount{}) {
				t.Fatalf("unproved mount claimed current: %+v", got)
			}
		})
	}
}

func TestHeldPressureCommandBindsBothBootReadsAndFullSample(t *testing.T) {
	pin := heldPressureFixturePin()
	inputs := pressureCommandFixtureInputs()
	var bracket []string
	var alias HeldPressureCommandExecutor
	baseRead := inputs.Read
	inputs.Read = func(ctx context.Context, s hosthealth.PressureSource, limit int) ([]byte, error) {
		if s == hosthealth.PressureBootID {
			bracket = append(bracket, "boot")
		}
		if s == hosthealth.PressureMeminfo {
			bracket = append(bracket, "memory")
			if got, err := alias.Run(ctx, PressureCommand, nil); got != nil || !errors.Is(err, ErrPressureCommand) {
				t.Fatal("copy acquired a nested attempt")
			}
		}
		return baseRead(ctx, s, limit)
	}
	cmd, err := newHeldPressureCommandExecutor(context.Background(), "synthetic-host", pin, func(context.Context) (PressureProcMount, bool) {
		bracket = append(bracket, "mount")
		return pin.Mount, true
	}, inputs)
	if err != nil {
		t.Fatal(err)
	}
	alias = *cmd
	wire, err := cmd.Run(context.Background(), PressureCommand, nil)
	if err != nil || !reflect.DeepEqual(bracket, []string{"mount", "mount", "boot", "memory", "boot", "mount"}) {
		t.Fatalf("sample not held inside exact pre/post bracket: %v (%v)", bracket, err)
	}
	got, err := hosthealth.DecodeHostPressureV1(wire)
	if err != nil || got.BootID != pin.BootID || got.MemoryAvailableBytes == nil || *got.MemoryAvailableBytes != 0 {
		t.Fatalf("wire no longer preserves reviewed boot or measured zero: %v", err)
	}
}

func TestHeldPressureCommandRefusesMountBootAndLifetimeDrift(t *testing.T) {
	for _, name := range []string{"mount before", "mount after", "inode after", "device after", "probe lost", "foreign boot", "changed boot", "cancel after"} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			pin := heldPressureFixturePin()
			inputs := pressureCommandFixtureInputs()
			var probes, boots, reads int
			baseRead := inputs.Read
			inputs.Read = func(ctx context.Context, s hosthealth.PressureSource, limit int) ([]byte, error) {
				reads++
				if s == hosthealth.PressureBootID {
					boots++
					if name == "foreign boot" || (name == "changed boot" && boots == 2) {
						return []byte("20293847-1234-5678-9abc-def012345678\n"), nil
					}
				}
				return baseRead(ctx, s, limit)
			}
			cmd, err := newHeldPressureCommandExecutor(ctx, "synthetic-host", pin, func(context.Context) (PressureProcMount, bool) {
				probes++
				got := pin.Mount
				switch {
				case name == "mount before" && probes == 2, name == "mount after" && probes == 3:
					got.UniqueMountID++
				case name == "inode after" && probes == 3:
					got.RootInode++
				case name == "device after" && probes == 3:
					got.DeviceMinor++
				case name == "probe lost" && probes == 3:
					return PressureProcMount{}, false
				case name == "cancel after" && probes == 3:
					cancel()
				}
				return got, true
			}, inputs)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := cmd.Run(ctx, PressureCommand, nil); got != nil || !errors.Is(err, ErrPressureCommand) {
				t.Fatalf("drifting scope returned wire: %v", err)
			}
			if name == "mount before" && reads != 0 {
				t.Fatal("mismatched mount read sample inputs")
			}
			if name == "changed boot" && boots != 2 {
				t.Fatal("did not exercise the actual closing boot read")
			}
		})
	}
}

func TestHeldPressureCommandRefusesAmbientFallbackAndWrongCommand(t *testing.T) {
	ctx := context.Background()
	pin := heldPressureFixturePin()
	fd, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer fd.Close()
	for _, proc := range []*os.File{nil, fd} {
		if cmd, err := NewHeldPressureCommandExecutor(ctx, proc, "synthetic-host", pin); cmd != nil || !errors.Is(err, ErrPressureCommand) {
			t.Fatal("missing or ordinary path acquired procfs witness")
		}
	}
	probes := 0
	cmd, err := newHeldPressureCommandExecutor(ctx, "synthetic-host", pin, func(context.Context) (PressureProcMount, bool) {
		probes++
		return pin.Mount, true
	}, pressureCommandFixtureInputs())
	if err != nil {
		t.Fatal(err)
	}
	if got, err := cmd.Run(ctx, PressureCommand+" --unsupported", nil); got != nil || err == nil || probes != 1 {
		t.Fatal("wrong command reached mount check")
	}
	bad := pin
	bad.BootID = "00000000-0000-0000-0000-000000000000"
	if bad.valid() {
		t.Fatal("an unmeasured zero boot was accepted as a pin")
	}
}
