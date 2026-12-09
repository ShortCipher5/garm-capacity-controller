//go:build linux

package dircapsule

import (
	"context"
	"io"
	"net"
	"sync"
	"time"
)

type relayDial func(context.Context) (net.Conn, error)

// relay only carries TCP bytes to the fixed dialer. No destination or file
// descriptor can travel in the guest TCP stream. Closing the relay on owner
// loss terminates both sides of each stream and prevents accepting new calls.
type relay struct {
	listener net.Listener
	ctx      context.Context
	cancel   context.CancelFunc
	done     chan struct{}
}

func startRelay(ctx context.Context, ln net.Listener, dial relayDial) *relay {
	ctx, cancel := context.WithCancel(ctx)
	r := &relay{listener: ln, ctx: ctx, cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(r.done)
		stop := context.AfterFunc(ctx, func() { ln.Close() })
		defer stop()
		slots := make(chan struct{}, 32)
		var active sync.WaitGroup
		defer active.Wait()
		defer cancel()
		for {
			client, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case slots <- struct{}{}:
				active.Go(func() {
					defer func() { <-slots }()
					copyStream(ctx, client, dial)
				})
			default:
				client.Close()
			}
		}
	}()
	return r
}

func (r *relay) close() {
	r.cancel()
	r.listener.Close()
	<-r.done
}

func copyStream(ctx context.Context, downstream net.Conn, dial relayDial) {
	defer downstream.Close()
	stopDownstream := context.AfterFunc(ctx, func() { downstream.Close() })
	defer stopDownstream()
	dialCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	upstream, err := dial(dialCtx)
	cancel()
	if err != nil {
		return
	}
	defer upstream.Close()
	stopUpstream := context.AfterFunc(ctx, func() { upstream.Close() })
	defer stopUpstream()
	var copied sync.WaitGroup
	copyHalf := func(to, from net.Conn) {
		_, err := io.Copy(to, from)
		if err == nil {
			if half, ok := to.(interface{ CloseWrite() error }); ok && half.CloseWrite() == nil {
				return
			}
		}
		to.Close()
		from.Close()
	}
	copied.Go(func() { copyHalf(upstream, downstream) })
	copyHalf(downstream, upstream)
	copied.Wait()
}
