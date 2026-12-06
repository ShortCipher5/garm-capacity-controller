//go:build linux

package nativecapsule

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestRuntimeImageRequiresExactReadOnlyBacking(t *testing.T) {
	file := unix.Stat_t{Dev: 41, Ino: 63}
	good := unix.LoopInfo64{Device: file.Dev, Inode: file.Ino, Flags: unix.LO_FLAGS_READ_ONLY | unix.LO_FLAGS_AUTOCLEAR}
	if !loopMatches(&good, file) {
		t.Fatal("exact read-only backing rejected")
	}
	for _, change := range []func(*unix.LoopInfo64){
		func(i *unix.LoopInfo64) { i.Flags &^= unix.LO_FLAGS_READ_ONLY },
		func(i *unix.LoopInfo64) { i.Inode++ },
		func(i *unix.LoopInfo64) { i.Device++ },
		func(i *unix.LoopInfo64) { i.Offset++ },
		func(i *unix.LoopInfo64) { i.Sizelimit++ },
	} {
		got := good
		change(&got)
		if loopMatches(&got, file) {
			t.Fatalf("mismatched backing accepted: %+v", got)
		}
	}
	if (*RuntimeImage)(nil).checkProcessRoot(1) {
		t.Fatal("missing runtime authority accepted")
	}
}
