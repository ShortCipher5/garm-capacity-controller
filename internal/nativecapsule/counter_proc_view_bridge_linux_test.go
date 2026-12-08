//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestCounterProcBridgeRefusesAbsentClosedAndCanceledInputs(t *testing.T) {
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	expired, end := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer end()
	view := qualifiedProcPIDView{root: root}
	for _, tc := range []struct {
		guest GuestKernel
		view  qualifiedProcPIDView
		ctx   context.Context
	}{
		{GuestKernel{}, view, context.Background()},
		{GuestKernel{state: &guestKernel{closed: true}}, view, context.Background()},
		{GuestKernel{state: &guestKernel{}}, qualifiedProcPIDView{}, context.Background()},
		{GuestKernel{state: &guestKernel{}}, view, ctx},
		{GuestKernel{state: &guestKernel{}}, view, expired},
		{GuestKernel{state: &guestKernel{}}, view, nil},
	} {
		if id, err := tc.guest.observeCounterIdentityInProcView(tc.ctx, tc.view); !errors.Is(err, ErrCapsule) || id.state != nil {
			t.Fatal("unqualified fixture returned a counter witness")
		}
	}
}

func TestCounterProcBridgeLocksExactOriginalGuestTuple(t *testing.T) {
	makeGuest := func() *guestKernel {
		return &guestKernel{owner: &Running{}, pid: 17, pidfd: 3, pidns: 4, cgroup: 5}
	}
	g := makeGuest()
	before, ok := counterProcGuestLocked(g)
	copy := g
	same, again := counterProcGuestLocked(copy)
	if !ok || !again || before != same {
		t.Fatal("the same held guest was not retained")
	}
	other, valid := counterProcGuestLocked(makeGuest())
	if !valid || before == other {
		t.Fatal("same numeric PID and descriptors in another handle joined")
	}
	g.pidfd++
	if updated, valid := counterProcGuestLocked(g); valid || updated == before {
		t.Fatal("aliased pidfd/pidns passed")
	}
	g.pidfd = 6
	updated, valid := counterProcGuestLocked(g)
	if !valid || updated == before {
		t.Fatal("changed pidfd was treated as original")
	}
	g.closed = true
	if _, valid := counterProcGuestLocked(g); valid {
		t.Fatal("closed resource retained live tuple")
	}
}
