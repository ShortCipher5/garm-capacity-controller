//go:build linux

package incussetup

import (
	"context"
	"errors"
	"os"
	"reflect"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestBridgeDPKGWorkerReadExclusionOwnsOrderAndRelease(t *testing.T) {
	for _, fault := range []string{"", "duplicate inode", "foreign device", "foreign owner", "metadata drift",
		"frontend busy", "database busy", "trigger busy", "canceled", "post-read drift", "read error", "unlock error", "canceled during release", "canceled during failed release"} {
		t.Run("fault="+fault, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var expected, current [3]bridgeDPKGDescriptorState
			roles := [3]string{"frontend", "database", "triggers"}
			var slots [3]bridgeDPKGReadLockSlot
			var events []string
			readErr := errors.New("fixture read failure")
			for i := range slots {
				f := bridgeDPKGDescriptorState{dev: 4, ino: uint64(i + 1), mode: unix.S_IFREG | 0600, links: 1}
				expected[i], current[i] = f, f
				slots[i] = bridgeDPKGReadLockSlot{
					stat: func() (bridgeDPKGDescriptorState, error) { return current[i], nil },
					apply: func(acquire bool) error {
						if acquire {
							events = append(events, "+"+roles[i])
							if fault == roles[i]+" busy" || (i == 2 && fault == "trigger busy") {
								return unix.EAGAIN
							}
							if i == 1 && fault == "canceled" {
								cancel()
							}
							return nil
						}
						events = append(events, "-"+roles[i])
						if i == 2 && (fault == "canceled during release" || fault == "canceled during failed release") {
							cancel()
						}
						if i == 1 && (fault == "unlock error" || fault == "canceled during failed release") {
							return unix.EIO
						}
						return nil
					},
				}
			}
			switch fault {
			case "duplicate inode":
				expected[1].ino = expected[0].ino
			case "foreign device":
				expected[1].dev++
			case "foreign owner":
				expected[1].uid++
			case "metadata drift":
				current[1].ctime.Nsec++
			}
			for i := range slots {
				slots[i].expected = expected[i]
			}
			err := readUnderBridgeDPKGWorkerLocks(ctx, slots, func(scope context.Context) error {
				if deadline, ok := scope.Deadline(); !ok || time.Until(deadline) > bridgeDPKGReadLockWait {
					t.Error("worker callback has no short bounded scope")
				}
				events = append(events, "read")
				if fault == "post-read drift" {
					current[0].mtime.Nsec++
				}
				if fault == "read error" {
					return readErr
				}
				return nil
			})
			want := []string{"+frontend", "+database", "+triggers", "read", "-triggers", "-database", "-frontend"}
			switch fault {
			case "duplicate inode", "foreign device", "foreign owner":
				want = nil
			case "metadata drift":
				want = []string{"+frontend", "-frontend"}
			case "frontend busy":
				want = []string{"+frontend"}
			case "database busy":
				want = []string{"+frontend", "+database", "-frontend"}
			case "trigger busy":
				want = []string{"+frontend", "+database", "+triggers", "-database", "-frontend"}
			case "canceled":
				want = []string{"+frontend", "+database", "-database", "-frontend"}
			}
			if !reflect.DeepEqual(events, want) {
				t.Fatalf("lock order = %q, want %q", events, want)
			}
			switch fault {
			case "":
				if err != nil {
					t.Fatal(err)
				}
			case "read error":
				if !errors.Is(err, readErr) {
					t.Fatal(err)
				}
			case "unlock error", "canceled during failed release":
				if !errors.Is(err, errBridgeDPKGRelease) {
					t.Fatal(err)
				}
			default:
				if !errors.Is(err, errBridgeDPKGReadExclusion) {
					t.Fatal(err)
				}
			}
		})
	}
}

func TestBridgeDPKGWorkerReadExclusionSyntheticOpenedFiles(t *testing.T) {
	dir := t.TempDir()
	var refs [3]bridgeDPKGWorkerLockRef
	for i, name := range []string{"frontend-fixture", "database-fixture", "triggers-fixture"} {
		f, err := os.CreateTemp(dir, name)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		state, err := bridgeDPKGStat(f)
		if err != nil {
			t.Fatal(err)
		}
		refs[i] = bridgeDPKGWorkerLockRef{file: f, expected: state}
	}
	set := bridgeDPKGWorkerLockSet{frontend: refs[0], database: refs[1], triggers: refs[2]}
	called := false
	if err := withBridgeDPKGWorkerReadExclusion(context.Background(), set, func(context.Context) error {
		called = true
		return nil
	}); err != nil || !called {
		t.Fatalf("fixture acquisition failed: called=%v err=%v", called, err)
	}
	for _, ref := range refs {
		if _, err := ref.file.Stat(); err != nil {
			t.Fatalf("borrowed descriptor was closed: %v", err)
		}
	}
}
