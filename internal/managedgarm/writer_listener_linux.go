//go:build linux

package managedgarm

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"syscall"
)

// listenerInode recognizes the exact IPv4 listener in procfs and rejects
// ambiguous same-port listeners (including wildcard and IPv6 aliases).
func listenerInode(v4, v6 []byte, address netip.AddrPort) (string, error) {
	ip := address.Addr().As4()
	target := fmt.Sprintf("%02X%02X%02X%02X:%04X", ip[3], ip[2], ip[1], ip[0], address.Port())
	port := fmt.Sprintf(":%04X", address.Port())
	var inode string
	for i, raw := range [][]byte{v4, v6} {
		lines := strings.Split(string(raw), "\n")
		if len(lines) == 0 || !strings.Contains(lines[0], "local_address") {
			return "", ErrBoundary
		}
		for _, line := range lines[1:] {
			if strings.TrimSpace(line) == "" {
				continue
			}
			f := strings.Fields(line)
			if len(f) < 10 {
				return "", ErrBoundary
			}
			if f[3] != "0A" || !strings.HasSuffix(f[1], port) {
				continue
			}
			if i != 0 || f[1] != target || inode != "" {
				return "", ErrBoundary
			}
			n, e := strconv.ParseUint(f[9], 10, 64)
			if e != nil || n == 0 {
				return "", ErrBoundary
			}
			inode = f[9]
		}
	}
	if inode == "" {
		return "", ErrBoundary
	}
	return inode, nil
}

func writerListenerIdentity(c PrivatePassthroughConfig) (string, error) {
	if c.WriterPID <= 1 || !digest.MatchString(c.WriterExecutableSHA256) {
		return "", ErrBoundary
	}
	addr, e := netip.ParseAddrPort(c.Writer)
	if e != nil || !addr.Addr().Is4() {
		return "", ErrBoundary
	}
	path := fmt.Sprintf("/proc/%d", c.WriterPID)
	start, e := processStartTime(c.WriterPID)
	if e != nil {
		return "", ErrBoundary
	}
	ns, e := os.Stat(path + "/ns/net")
	self, se := os.Stat("/proc/self/ns/net")
	if e != nil || se != nil || !os.SameFile(ns, self) {
		return "", ErrBoundary
	}
	ex, e := os.Open(path + "/exe")
	if e != nil {
		return "", ErrBoundary
	}
	defer ex.Close()
	before, e := ex.Stat()
	if e != nil || !before.Mode().IsRegular() || before.Size() <= 0 || before.Size() > 128<<20 {
		return "", ErrBoundary
	}
	h := sha256.New()
	n, e := io.Copy(h, io.LimitReader(ex, 128<<20+1))
	if e != nil || n != before.Size() || hex.EncodeToString(h.Sum(nil)) != c.WriterExecutableSHA256 {
		return "", ErrBoundary
	}
	readInode := func() (string, error) {
		v4, e := boundedRead(path+"/net/tcp", 4<<20)
		if e != nil {
			return "", ErrBoundary
		}
		v6, e := boundedRead(path+"/net/tcp6", 4<<20)
		if e != nil {
			return "", ErrBoundary
		}
		return listenerInode(v4, v6, addr)
	}
	inode, e := readInode()
	if e != nil {
		return "", ErrBoundary
	}
	owns := func() bool {
		f, e := os.Open(path + "/fd")
		if e != nil {
			return false
		}
		defer f.Close()
		dirs, e := f.Readdirnames(4097)
		if e != io.EOF && e != nil || len(dirs) > 4096 {
			return false
		}
		for _, d := range dirs {
			if _, e := strconv.ParseUint(d, 10, 32); e != nil {
				return false
			}
			link, e := os.Readlink(path + "/fd/" + d)
			if e == nil && link == "socket:["+inode+"]" {
				return true
			}
		}
		return false
	}
	if !owns() {
		return "", ErrBoundary
	}
	again, e := readInode()
	after, ae := processStartTime(c.WriterPID)
	afterExe, xe := os.Stat(path + "/exe")
	afterNS, ne := os.Stat(path + "/ns/net")
	if e != nil || ae != nil || xe != nil || ne != nil || again != inode || after != start || !os.SameFile(before, afterExe) || !os.SameFile(ns, afterNS) || !owns() {
		return "", ErrBoundary
	}
	st, ok := ns.Sys().(*syscall.Stat_t)
	if !ok {
		return "", ErrBoundary
	}
	return fmt.Sprintf("%d:%d:%d:%d:%s:%s", c.WriterPID, start, st.Dev, st.Ino, inode, c.WriterExecutableSHA256), nil
}
