//go:build linux

package managedgarm

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// PrivatePassthroughConfig is a narrowly scoped disposable-site transport.
// It has no TLS credentials, administration token, or arbitrary namespace
// path. TLS authentication remains end-to-end at the original endpoint.
type PrivatePassthroughConfig struct {
	Boundary               Specification `json:"boundary"`
	Mode                   string        `json:"mode"`
	Listen                 string        `json:"listen"`
	Peer                   string        `json:"peer"`
	Writer                 string        `json:"writer,omitempty"`
	WriterPID              int           `json:"writer_pid,omitempty"`
	WriterExecutableSHA256 string        `json:"writer_executable_sha256,omitempty"`
	ExpectedGeneration     string        `json:"expected_generation,omitempty"`
	ExpiresAt              string        `json:"expires_at,omitempty"`
}

func (c PrivatePassthroughConfig) validate() error {
	l, e := netip.ParseAddrPort(c.Listen)
	p, pe := netip.ParseAddr(c.Peer)
	if e != nil || pe != nil || !l.Addr().Is4() || !p.Is4() || !validSpec(c.Boundary) || !c.Boundary.RequireUnpublishedIngress || !c.Boundary.GuardedDirStagedGateway {
		return ErrBoundary
	}
	if c.Mode != "gateway-writer" && (c.WriterPID != 0 || c.WriterExecutableSHA256 != "") {
		return ErrBoundary
	}
	if c.ingressMode() {
		if l.String() != c.Listen || p.String() != c.Peer || c.Writer != "" || !c.validIngressExpiry(time.Now().UTC()) {
			return ErrBoundary
		}
	} else if c.ExpiresAt != "" {
		// Preserve legacy route semantics and never silently ignore an expiry.
		return ErrBoundary
	}
	switch c.Mode {
	case "stock-loopback":
		if l.String() != "127.0.0.1:9445" || p.String() != "127.0.0.1" || c.Writer != "" {
			return ErrBoundary
		}
	case "stock-peer":
		if !l.Addr().IsPrivate() || l.Port() != 19445 || !p.IsPrivate() || p == l.Addr() || c.Writer != "" {
			return ErrBoundary
		}
	case "stock-ingress-loopback":
		if c.Listen != "127.0.0.1:18443" || c.Peer != "127.0.0.1" {
			return ErrBoundary
		}
	case "stock-ingress-peer":
		if !l.Addr().IsPrivate() || l.Port() != 18443 || !p.IsPrivate() || p == l.Addr() {
			return ErrBoundary
		}
	case "gateway-writer":
		w, we := netip.ParseAddrPort(c.Writer)
		if c.WriterPID <= 1 || !digest.MatchString(c.WriterExecutableSHA256) || we != nil || !w.Addr().Is4() || !w.Addr().IsPrivate() || w.Port() != 9440 || !l.Addr().IsPrivate() || l.Port() != 19440 || !p.IsPrivate() || p == l.Addr() || w.Addr() == l.Addr() || w.Addr() == p {
			return ErrBoundary
		}
	default:
		return ErrBoundary
	}
	return nil
}

func (c PrivatePassthroughConfig) ingressMode() bool {
	return c.Mode == "stock-ingress-loopback" || c.Mode == "stock-ingress-peer"
}

func (c PrivatePassthroughConfig) ingressExpiry() (time.Time, error) {
	expires, err := time.Parse(time.RFC3339, c.ExpiresAt)
	if err != nil || expires.UTC().Format(time.RFC3339) != c.ExpiresAt {
		return time.Time{}, ErrBoundary
	}
	return expires.UTC(), nil
}

func (c PrivatePassthroughConfig) validIngressExpiry(now time.Time) bool {
	expires, err := c.ingressExpiry()
	return err == nil && now.Before(expires) && expires.Sub(now) <= 24*time.Hour
}

// Apply a hard lifetime to the listener and all open connection pumps. A
// successor must obtain a fresh independently reviewed generation+route pin.
func privatePassthroughContext(ctx context.Context, c PrivatePassthroughConfig) (context.Context, context.CancelFunc, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, nil, ErrBoundary
	}
	if !c.ingressMode() {
		return ctx, func() {}, nil
	}
	expires, err := c.ingressExpiry()
	if err != nil || !c.validIngressExpiry(time.Now().UTC()) {
		return nil, nil, ErrBoundary
	}
	bounded, stop := context.WithDeadline(ctx, expires)
	return bounded, stop, nil
}

func (c PrivatePassthroughConfig) namespaceTarget() string {
	switch c.Mode {
	case "stock-loopback", "stock-peer":
		return "127.0.0.1:9445"
	case "stock-ingress-loopback", "stock-ingress-peer":
		return stockIngressNamespaceTarget
	default:
		return ""
	}
}

func samePassthroughGeneration(a, b Observation) bool {
	return a.namespace != "" && a.namespace == b.namespace && a.namespaceDev == b.namespaceDev && a.namespaceIno == b.namespaceIno && a.garmPID == b.garmPID && a.processStart == b.processStart && a.ids == b.ids && a.containerPIDs == b.containerPIDs && a.containerStarts == b.containerStarts
}

// ObservePrivatePassthroughGeneration is read-only. A reviewer may pin its
// result in expected_generation after examining the actual topology.
func ObservePrivatePassthroughGeneration(ctx context.Context, c PrivatePassthroughConfig) (string, error) {
	if ctx == nil || c.validate() != nil {
		return "", ErrBoundary
	}
	bounded, stop, e := privatePassthroughContext(ctx, c)
	if e != nil {
		return "", ErrBoundary
	}
	defer stop()
	o, e := Observe(bounded, c.Boundary)
	if e != nil || bounded.Err() != nil {
		return "", ErrBoundary
	}
	return combinedPassthroughGeneration(o, c)
}
func passthroughGeneration(o Observation) (string, error) {
	boot, e := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if e != nil || !stockUUID(strings.TrimSpace(string(boot))) || o.garmPID <= 1 || o.processStart == 0 || o.namespaceIno == 0 || o.namespace == "" {
		return "", ErrBoundary
	}
	for i, p := range o.containerPIDs {
		if p <= 1 || o.containerStarts[i] == 0 {
			return "", ErrBoundary
		}
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("garm-private-passthrough/v2\x00%s\x00%d\x00%d\x00%d\x00%d\x00%s\x00%s\x00%s\x00%s\x00%v\x00%v", strings.TrimSpace(string(boot)), o.garmPID, o.processStart, o.namespaceDev, o.namespaceIno, o.namespace, o.ids[0], o.ids[1], o.ids[2], o.containerPIDs, o.containerStarts)))), nil
}

func combinedPassthroughGeneration(o Observation, c PrivatePassthroughConfig) (string, error) {
	stock, e := passthroughGeneration(o)
	if e != nil {
		return "", ErrBoundary
	}
	if c.ingressMode() {
		if c.validate() != nil {
			return "", ErrBoundary
		}
		// The prior stock generation binds all three actual process identities
		// and network namespace. Also bind the entire static configuration,
		// including boundary image/custody/socket pins, route and expiry. Omit
		// only the self-referential expected digest. The process holds this
		// parsed value for its entire lifetime; it never reloads mutable input.
		c.ExpectedGeneration = ""
		raw, err := json.Marshal(c)
		if err != nil {
			return "", ErrBoundary
		}
		return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("garm-private-ingress/v1\x00%s\x00%s\x00%x", stock, c.namespaceTarget(), raw)))), nil
	}
	if c.Mode != "gateway-writer" {
		return stock, nil
	}
	writer, e := writerListenerIdentity(c)
	if e != nil {
		return "", ErrBoundary
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte("gateway-writer/v1\x00"+stock+"\x00"+c.Writer+"\x00"+writer))), nil
}

// ServePrivatePassthrough accepts only one configured exact IPv4 source on a
// literal address, with fixed destination ports. Re-observation failure
// irrevocably stops this invocation and closes active sockets. The supervisor
// must not restart it automatically: a successor requires site re-review.
func ServePrivatePassthrough(ctx context.Context, c PrivatePassthroughConfig) error {
	if ctx == nil || c.validate() != nil || !digest.MatchString(c.ExpectedGeneration) {
		return ErrBoundary
	}
	ctx, stop, e := privatePassthroughContext(ctx, c)
	if e != nil {
		return ErrBoundary
	}
	defer stop()
	first, e := Observe(ctx, c.Boundary)
	if e != nil || ctx.Err() != nil {
		return ErrBoundary
	}
	initial, e := combinedPassthroughGeneration(first, c)
	if e != nil || initial != c.ExpectedGeneration {
		return ErrBoundary
	}
	check := func(ctx context.Context) (Observation, error) {
		bounded, stop := context.WithTimeout(ctx, 5*time.Second)
		defer stop()
		o, e := Observe(bounded, c.Boundary)
		if e != nil || bounded.Err() != nil || !samePassthroughGeneration(first, o) {
			return Observation{}, ErrBoundary
		}
		actual, e := combinedPassthroughGeneration(o, c)
		if e != nil || actual != c.ExpectedGeneration {
			return Observation{}, ErrBoundary
		}
		return o, nil
	}
	// Only this root-owned process receives the Docker socket. No key or
	// listener is installed in the stock namespace.
	dial := func(ctx context.Context, o Observation) (net.Conn, error) {
		if c.Mode == "gateway-writer" {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", c.Writer)
		}

		target := c.namespaceTarget()
		if target == "" {
			return nil, ErrBoundary
		}
		n, e := o.OpenNetworkNamespace()
		if e != nil {
			return nil, ErrBoundary
		}
		defer n.Close()
		if c.ingressMode() {
			return dialStockIngressNamespace(ctx, n)
		}
		return dialNamespaceAddress(ctx, n, target)
	}
	listener, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", c.Listen)
	if e != nil {
		return ErrBoundary
	}
	defer listener.Close()
	return servePrivatePassthrough(ctx, listener, c.Peer, check, dial)
}

func servePrivatePassthrough(parent context.Context, l net.Listener, peer string,
	check func(context.Context) (Observation, error), dial func(context.Context, Observation) (net.Conn, error)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	var wg sync.WaitGroup
	var once sync.Once
	failed := make(chan struct{})
	fail := func() { once.Do(func() { close(failed); cancel(); l.Close() }) }
	defer func() { cancel(); l.Close(); wg.Wait() }()
	// Periodically close even idle listeners and active connections after
	// topology drift. A TCP connection itself cannot move to a new namespace.
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				l.Close()
				return
			case <-t.C:
				if _, e := check(ctx); e != nil {
					fail()
					return
				}
			}
		}
	}()
	slots := make(chan struct{}, 4)
	for {
		in, e := l.Accept()
		if e != nil {
			select {
			case <-failed:
				return ErrBoundary
			default:
			}
			if parent.Err() != nil {
				return nil
			}
			return ErrBoundary
		}
		a, ok := in.RemoteAddr().(*net.TCPAddr)
		if !ok || a.IP.String() != peer {
			in.Close()
			continue
		}
		select {
		case slots <- struct{}{}:
		default:
			in.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			defer in.Close()
			turn, stop := context.WithTimeout(ctx, 45*time.Second)
			defer stop()
			o, e := check(turn)
			if e != nil {
				fail()
				return
			}
			out, e := dial(turn, o)
			if e != nil {
				return
			}
			defer out.Close()
			if _, e = check(turn); e != nil {
				fail()
				return
			}
			if turn.Err() != nil {
				return
			}
			dead, _ := turn.Deadline()
			if in.SetDeadline(dead) != nil || out.SetDeadline(dead) != nil {
				return
			}
			closeBoth := func() { in.Close(); out.Close() }
			stopClose := context.AfterFunc(turn, closeBoth)
			defer stopClose()
			// A hard connection deadline and two bounded pumps permit no arbitrary
			// protocol parsing, TLS termination, or retry into another generation.
			done := make(chan struct{}, 2)
			pump := func(dst, src net.Conn) {
				_, err := io.Copy(dst, src)
				if err == nil {
					if c, ok := dst.(*net.TCPConn); ok {
						_ = c.CloseWrite()
					}
				} else if !errors.Is(err, net.ErrClosed) {
					closeBoth()
				}
				done <- struct{}{}
			}
			go pump(out, in)
			go pump(in, out)
			<-done
			<-done
		}()
	}
}
