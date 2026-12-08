package main

import (
	"context"
	"net"
	"strconv"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

type observerPreparedBinder func(context.Context, string, string) (net.Listener, error)

// openPreparedObserverListener is only for the separate signed mode. It
// accepts no caller listener and takes ownership of a freshly bound exact
// signed loopback IP and port. Cancellation closes the listener for new work;
// it is not a guarantee about already accepted or in-flight responses.
func openPreparedObserverListener(ctx context.Context, signedAddress string, supplied net.Listener, bind observerPreparedBinder) (net.Listener, func(), error) {
	bad := gatewayrpc.ErrConfiguration
	if ctx == nil || ctx.Err() != nil || supplied != nil || bind == nil {
		return nil, nil, bad
	}
	host, rawPort, err := net.SplitHostPort(signedAddress)
	ip := net.ParseIP(host)
	port, portErr := strconv.ParseUint(rawPort, 10, 16)
	if err != nil || ip == nil || !ip.IsLoopback() || portErr != nil || port == 0 {
		return nil, nil, bad
	}
	l, err := bind(ctx, "tcp", signedAddress)
	if err != nil {
		if l != nil {
			_ = l.Close()
		}
		return nil, nil, err
	}
	if l == nil {
		return nil, nil, bad
	}
	// Install cancellation closure before validating or passing the listener
	// to any worker. If bind itself completed across cancellation, closing
	// is also synchronous below so the cancelled listener never escapes.
	closeListener := func() { _ = l.Close() }
	stop := context.AfterFunc(ctx, closeListener)
	release := func() {
		stop()
		closeListener()
	}
	addr, ok := l.Addr().(*net.TCPAddr)
	if ctx.Err() != nil || !ok || addr == nil || addr.Port != int(port) || addr.Zone != "" || !addr.IP.Equal(ip) {
		release()
		return nil, nil, bad
	}
	return l, release, nil
}
