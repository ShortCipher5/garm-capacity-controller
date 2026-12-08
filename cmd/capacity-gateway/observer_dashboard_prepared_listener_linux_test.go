package main

import (
	"context"
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type observerPreparedTestListener struct {
	addr   *net.TCPAddr
	closed chan struct{}
	once   sync.Once
}

func (l *observerPreparedTestListener) Addr() net.Addr { return l.addr }
func (l *observerPreparedTestListener) Accept() (net.Conn, error) {
	panic("preflight attempted acceptance")
}
func (l *observerPreparedTestListener) Close() error {
	l.once.Do(func() { close(l.closed) })
	return nil
}

func TestPreparedObserverListenerRefusesSuppliedOrMismatchedAddress(t *testing.T) {
	expected := "127.0.0.1:9488"
	supplied := &observerPreparedTestListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9488}, closed: make(chan struct{})}
	dontBind := func(context.Context, string, string) (net.Listener, error) {
		t.Fatal("prepared startup attempted to bind with an arbitrary supplied listener")
		return nil, nil
	}
	if l, release, err := openPreparedObserverListener(t.Context(), expected, supplied, dontBind); l != nil || release != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("prepared startup accepted a supplied listener even on the signed address")
	}
	if err := runExplicitSignedObserverPressure(t.Context(), "absent", nil, supplied); !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("explicit entrypoint accepted a supplied listener")
	}
	select {
	case <-supplied.closed:
		t.Fatal("rejection took ownership of caller listener")
	default:
	}
	for _, addr := range []*net.TCPAddr{{IP: net.ParseIP("127.0.0.1"), Port: 9489}, {IP: net.ParseIP("127.0.0.2"), Port: 9488}} {
		mismatch := &observerPreparedTestListener{addr: addr, closed: make(chan struct{})}
		if l, release, err := openPreparedObserverListener(t.Context(), expected, nil, func(context.Context, string, string) (net.Listener, error) {
			return mismatch, nil
		}); l != nil || release != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("prepared startup accepted a different IP or port")
		}
		select {
		case <-mismatch.closed:
		default:
			t.Fatal("mismatched owned listener was not closed")
		}
	}
	if l, release, err := openPreparedObserverListener(t.Context(), "127.0.0.1:0", nil, dontBind); l != nil || release != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("signed prepared mode accepted an unspecified port")
	}
}

func TestPreparedObserverListenerRevocationDuringBindOrOwnershipCloses(t *testing.T) {
	for _, duringBind := range []bool{true, false} {
		owner, revoke := context.WithCancel(t.Context())
		fake := &observerPreparedTestListener{addr: &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 9488}, closed: make(chan struct{})}
		l, release, err := openPreparedObserverListener(owner, "127.0.0.1:9488", nil, func(ctx context.Context, network, address string) (net.Listener, error) {
			if ctx != owner || network != "tcp" || address != "127.0.0.1:9488" {
				t.Fatal("binder did not get the signed address and exact owner")
			}
			if duringBind {
				revoke()
			}
			return fake, nil
		})
		if duringBind {
			if l != nil || release != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("listener escaped cancellation across bind")
			}
			select {
			case <-fake.closed:
			default:
				t.Fatal("cancelled listener was not synchronously closed")
			}
			continue
		}
		if err != nil || l != fake || release == nil {
			revoke()
			t.Fatalf("valid owned bind did not succeed: %v", err)
		}
		revoke()
		select {
		case <-fake.closed:
		case <-time.After(time.Second):
			t.Error("owner withdrawal did not close listener")
		}
		release()
	}
}
