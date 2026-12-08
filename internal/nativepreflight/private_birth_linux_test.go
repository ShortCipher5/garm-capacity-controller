//go:build linux

package nativepreflight

import (
	"context"
	"errors"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"golang.org/x/sys/unix"
)

func TestFreshPrivateBirthRefusesOccupiedOrAmbiguousPaths(t *testing.T) {
	mountName := filepath.Base(nativezfs.ArtifactMount)
	for _, tc := range []struct {
		name, occupied, ambiguous, reason string
		openErr                           string
		wantClosed                        []int
	}{
		{"unconsumed private paths", "", "", "fresh_birth_paths_observed", "", []int{91, 90}},
		{"lost acknowledgement attempt", "attempt.json", "", "prior_birth_state_present", "", []int{90}},
		{"completion without attempt", "complete.json", "", "prior_birth_state_present", "", []int{90}},
		{"existing mount path", mountName, "", "artifact_mount_path_occupied", "", []int{91, 90}},
		{"unseen registry", "", "", "private_birth_registry_unavailable", nativezfs.ArtifactRegistry, nil},
		{"unseen mount parent", "", "", "private_birth_paths_unavailable", filepath.Dir(nativezfs.ArtifactMount), []int{90}},
		{"ambiguous registry entry", "", "attempt.json", "private_birth_paths_unavailable", "", []int{90}},
		{"ambiguous mount path", "", mountName, "private_birth_paths_unavailable", "", []int{91, 90}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var closed []int
			check, err := readFreshPrivateBirth(context.Background(), func(p string, private bool) (int, error) {
				if p == tc.openErr {
					return -1, unix.ENOENT
				}
				switch {
				case p == nativezfs.ArtifactRegistry && private:
					return 90, nil
				case p == filepath.Dir(nativezfs.ArtifactMount) && !private:
					return 91, nil
				default:
					t.Fatalf("unexpected probe: %s %t", p, private)
					return -1, unix.EINVAL
				}
			}, func(fd int, n string) (bool, error) {
				if !(fd == 90 && (n == "attempt.json" || n == "complete.json") ||
					fd == 91 && n == filepath.Base(nativezfs.ArtifactMount)) {
					t.Fatalf("unrelated entry probed: %d %s", fd, n)
				}
				if n == tc.ambiguous {
					return false, unix.EACCES
				}
				return n == tc.occupied, nil
			}, func(fd int) error { closed = append(closed, fd); return nil })
			state := "missing_or_unsupported"
			if tc.reason == "fresh_birth_paths_observed" {
				state = "observed_prerequisite_only"
			}
			if err != nil || check.Name != "private_birth_paths" || check.State != state || check.Observed != tc.reason ||
				!reflect.DeepEqual(closed, tc.wantClosed) {
				t.Fatalf("unexpected prerequisite: %+v, err=%v closed=%v", check, err, closed)
			}
		})
	}
}

func TestFreshPrivateBirthDirectoryPermissions(t *testing.T) {
	for _, tc := range []struct {
		mode    uint32
		uid     uint32
		private bool
		ok      bool
	}{
		{unix.S_IFDIR | 0755, 0, false, true},
		{unix.S_IFDIR | 0700, 0, true, true},
		{unix.S_IFDIR | 0755, 0, true, false},
		{unix.S_IFDIR | 0775, 0, false, false},
		{unix.S_IFDIR | 0777, 0, false, false},
		{unix.S_IFDIR | 02700, 0, true, false},
		{unix.S_IFDIR | 01700, 0, false, false},
		{unix.S_IFDIR | 0700, 1000, true, false},
		{unix.S_IFLNK | 0700, 0, false, false},
		{unix.S_IFREG | 0700, 0, false, false},
	} {
		if got := birthDirectoryMode(unix.Stat_t{Mode: tc.mode, Uid: tc.uid}, tc.private); got != tc.ok {
			t.Fatalf("mode=%#o uid=%d private=%t got=%t", tc.mode, tc.uid, tc.private, got)
		}
	}
}

func TestFreshPrivateBirthCancellationDoesNotProbe(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if check, err := readFreshPrivateBirth(ctx, nil, nil, nil); !errors.Is(err, context.Canceled) || check != (Check{}) {
		t.Fatal("canceled request produced a result")
	}
}
