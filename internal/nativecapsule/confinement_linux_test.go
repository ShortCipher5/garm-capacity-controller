//go:build linux

package nativecapsule

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestPrivateAdminRequiresSameRestrictedZFSMount(t *testing.T) {
	root := unix.Statx_t{Mask: unix.STATX_BASIC_STATS | unix.STATX_MNT_ID, Mnt_id: 10,
		Uid: 100000000, Gid: 100000000, Ino: 22, Mode: unix.S_IFDIR | 0700}
	directory, socket := root, root
	directory.Ino, socket.Ino = 23, 24
	socket.Mode, socket.Nlink = unix.S_IFSOCK|0660, 1
	if !privateAdminStats(root, directory, socket, root.Uid, root.Gid) {
		t.Fatal("verified private pathname rejected")
	}
	for _, change := range []func(*unix.Statx_t, *unix.Statx_t, *unix.Statx_t){
		func(r, _, _ *unix.Statx_t) { r.Mode = unix.S_IFDIR | 0755 },
		func(_, d, _ *unix.Statx_t) { d.Mode = unix.S_IFDIR | 0710 },
		func(_, d, _ *unix.Statx_t) { d.Mnt_id++ },
		func(_, _, s *unix.Statx_t) { s.Uid++ },
		func(_, _, s *unix.Statx_t) { s.Mode = unix.S_IFLNK | 0777 },
	} {
		a, b, c := root, directory, socket
		change(&a, &b, &c)
		if privateAdminStats(a, b, c, root.Uid, root.Gid) {
			t.Fatal("unsafe socket pathname accepted")
		}
	}
}

func TestConfinementRejectsNativeLibraryOverlayAndForeignRuntime(t *testing.T) {
	raw := "1 0 7:0 / / ro - ext4 /dev/loop0 ro\n" +
		"2 1 0:2 / /proc rw - proc proc rw\n" +
		"3 1 0:3 / /run rw - tmpfs tmpfs rw\n" +
		"4 1 0:4 / " + RuntimeRoot + " rw - zfs dedicated/birth/runtime rw\n"
	if !confinedMounts(raw, 4, "dedicated/birth/runtime") ||
		confinedMounts(raw, 4, "other/birth/runtime") ||
		confinedMounts(raw+"5 1 0:5 / /usr/lib rw - tmpfs tmpfs rw\n", 4, "dedicated/birth/runtime") {
		t.Fatal("live runtime mount scope failed")
	}
	maps := "1000-2000 r-xp 00000000 07:00 2 " + NativePath + "\n" +
		"3000-4000 r-xp 00000000 07:00 3 /usr/lib/libc.so.6\n"
	if !sealedCodeMaps(maps, unix.Mkdev(7, 0)) ||
		sealedCodeMaps(maps+"5000-6000 r-xp 00000000 00:04 4 /run/lib.so\n", unix.Mkdev(7, 0)) ||
		sealedCodeMaps(strings.Replace(maps, "r-xp", "rwxp", 1), unix.Mkdev(7, 0)) {
		t.Fatal("sealed executable mapping check failed")
	}
}

func TestNativeTCPListenerRefusesAlternateManagementRoute(t *testing.T) {
	const header = "sl local_address rem_address st tx_queue tr retrnsmt uid timeout inode\n"
	const dns = "0: 0101040A:0035 00000000:0000 0A 0:0 0:0 0 0 0 5\n"
	if !onlyDNSListeners(header+dns, "tcp", "10.4.1.1/24") ||
		onlyDNSListeners(header+dns, "tcp", "10.4.2.1/24") ||
		onlyDNSListeners(header+strings.Replace(dns, ":0035", ":20FB", 1), "tcp", "10.4.1.1/24") ||
		onlyDNSListeners(header+dns, "tcp6", "10.4.1.1/24") {
		t.Fatal("native listener scope failed")
	}
}
