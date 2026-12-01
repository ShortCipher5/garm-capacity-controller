//go:build linux

package nativecapsule

import (
	"context"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
)

func TestCounterProcessStart(t *testing.T) {
	stat := "23 (job ) (with parens)) S " + strings.Repeat("0 ", 18) + " 89 2"
	if n, err := counterProcessStart(23, stat); err != nil || n != 89 {
		t.Fatalf("start ticks = %d, err = %v", n, err)
	}
	for _, bad := range []string{
		"", "24" + stat[2:], "23 (cut-off", "23 (job) S 0",
		strings.Replace(stat, ") S ", ") Z ", 1),
		strings.Replace(stat, " 89 ", " 0 ", 1),
		strings.Replace(stat, " 89 ", fmt.Sprintf(" %d0 ", uint64(math.MaxUint64)), 1),
	} {
		if n, err := counterProcessStart(23, bad); err == nil || n != 0 {
			t.Fatalf("accepted invalid stat evidence: %d, %v", n, err)
		}
	}
}

func TestCounterIdentityRefusesUnobservedGuest(t *testing.T) {
	for _, g := range []GuestKernel{{}, {state: &guestKernel{closed: true}}, {state: &guestKernel{pid: os.Getpid()}}} {
		if c, err := g.ObserveCounterIdentity(context.Background()); err == nil || c.Current() {
			t.Fatal("unobserved guest yielded counter custody")
		}
	}
	var c CounterIdentity
	if pid, fd, err := c.OpenWorkload(); err == nil || pid != 0 || fd != nil || c.Current() {
		t.Fatal("empty witness opened a cgroup")
	}
}
