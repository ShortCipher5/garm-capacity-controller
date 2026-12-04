//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCounterIdentityParsesOnlyBoundedBootAndStartFields(t *testing.T) {
	const boot = "00112233-4455-6677-8899-aabbccddeeff"
	if got, err := parseCounterBootID(boot + "\n"); err != nil || got != boot {
		t.Fatalf("boot %q: %v", got, err)
	}
	for _, s := range []string{"", boot, strings.ToUpper(boot) + "\n", boot + "\nextra", "00000000-0000-0000-0000-000000000000\n"} {
		if _, err := parseCounterBootID(s); !errors.Is(err, ErrCapsule) {
			t.Fatalf("accepted invalid boot %q", s)
		}
	}
	makeStat := func(pid int, state, ticks string) string {
		// The process comm can contain spaces and ')'; state is field 3
		// and the start ticks must be field 22, not a neighboring counter.
		return strconv.Itoa(pid) + " (fixture ) name) " + state + strings.Repeat(" 8", 18) + " " + ticks + " 9\n"
	}
	if got, err := parseCounterProcessStart(23, makeStat(23, "R", "937")); err != nil || got != 937 {
		t.Fatalf("start %d: %v", got, err)
	}
	for _, s := range []string{makeStat(24, "R", "937"), makeStat(23, "X", "937"), makeStat(23, "Z", "937"),
		makeStat(23, "R", "0"), makeStat(23, "R", "+5"), makeStat(23, "S", "012"),
		makeStat(23, "I", "18446744073709551616"), "23 (short) R 1 2",
		"23 (fake)R" + strings.Repeat(" 8", 18) + " 937"} {
		if _, err := parseCounterProcessStart(23, s); !errors.Is(err, ErrCapsule) {
			t.Fatalf("accepted invalid stat %q", s)
		}
	}
}

func TestCounterIdentityRefusesAbsentCanceledAndClosedCustody(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, g := range []GuestKernel{{}, {state: &guestKernel{closed: true}}} {
		for _, c := range []context.Context{nil, ctx, context.Background()} {
			if out, err := g.ObserveCounterIdentity(c); !errors.Is(err, ErrCapsule) || out.Current() {
				t.Fatal("unheld or closed guest yielded counter identity")
			}
		}
	}
	identity := CounterIdentity{&counterIdentityState{guest: &guestKernel{closed: true}}}
	copy := identity
	for _, c := range []CounterIdentity{{}, identity, copy} {
		if c.Current() {
			t.Fatal("unheld counter reports current")
		}
		if pid, f, err := c.OpenWorkload(context.Background()); pid != 0 || f != nil || !errors.Is(err, ErrCapsule) {
			t.Fatal("unheld counter opened a workload")
		}
	}
	if !copy.state.revoked {
		t.Fatal("observed loss was not latched across copies")
	}
	if pid, f, err := copy.OpenWorkload(ctx); pid != 0 || f != nil || !errors.Is(err, ErrCapsule) {
		t.Fatal("canceled request opened a workload")
	}
}

func TestCounterIdentityRejectsOrdinaryDirectoryDescriptor(t *testing.T) {
	fd, err := unix.Open(t.TempDir(), unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	if key, ok := readCounterGroupKey(fd); ok || key != (counterGroupKey{}) {
		t.Fatal("ordinary directory supplied cgroup identity")
	}
}
