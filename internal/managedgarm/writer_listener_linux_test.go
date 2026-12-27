//go:build linux

package managedgarm

import (
	"crypto/sha256"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func TestWriterListenerInodeExactScope(t *testing.T) {
	header := " sl local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
	row := "0: 02FE1FAC:24E0 00000000:0000 0A 0:0 00:0 0 0 0 998\n"
	peer := netip.MustParseAddrPort("172.31.254.2:9440")
	if got, e := listenerInode([]byte(header+row), []byte(header), peer); e != nil || got != "998" {
		t.Fatalf("%s %v", got, e)
	}
	for _, bad := range []string{"", row + row, strings.Replace(row, "02FE1FAC", "00000000", 1), strings.Replace(row, "0A", "01", 1), strings.Replace(row, "998", "0", 1)} {
		if _, e := listenerInode([]byte(header+bad), []byte(header), peer); e == nil {
			t.Fatal("ambiguous/missing listener accepted")
		}
	}
	if _, e := listenerInode([]byte(header+row), []byte(header+row), peer); e == nil {
		t.Fatal("IPv6 ambiguity accepted")
	}
}

// Exercise real kernel listener/socket ownership, not a proc fixture. The
// CLI separately restricts gateway writer endpoints to a private IP:9440.
func TestWriterListenerPositiveKernelOwnership(t *testing.T) {
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	f, e := os.Open("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		t.Fatal(e)
	}
	c := PrivatePassthroughConfig{WriterPID: os.Getpid(), Writer: l.Addr().String(), WriterExecutableSHA256: fmt.Sprintf("%x", h.Sum(nil))}
	first, e := writerListenerIdentity(c)
	if e != nil || first == "" {
		t.Fatalf("exact live kernel listener not proven %v", e)
	}
	if e = l.Close(); e != nil {
		t.Fatal(e)
	}
	if _, e = writerListenerIdentity(c); e == nil {
		t.Fatal("closed listener still proven")
	}
}
