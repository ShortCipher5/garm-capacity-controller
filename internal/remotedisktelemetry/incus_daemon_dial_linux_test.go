package remotedisktelemetry

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

func TestIncusCustodyHTTPDialPreservesReviewedLease(t *testing.T) {
	var requests atomic.Int32
	// A real http.Transport over a single in-memory socket keeps this
	// deadline regression independent of host socket permissions. The
	// separate hosted fixture exercises the actual Incus Unix endpoint.

	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	expected, _ := ctx.Deadline()
	var dials atomic.Int32
	transport := &http.Transport{DisableKeepAlives: true, DialContext: boundedIncusCustodyDial(ctx, func(got context.Context, _, _ string) (net.Conn, error) {
		dials.Add(1)
		end, ok := got.Deadline()
		if !ok || !end.Equal(expected) || got.Err() != nil {
			return nil, ErrLocalDaemonCustody
		}
		client, server := net.Pipe()
		_ = server.SetDeadline(expected)
		go func() {
			defer server.Close()
			req, err := http.ReadRequest(bufio.NewReader(server))
			if err != nil {
				return
			}
			defer req.Body.Close()
			requests.Add(1)
			if req.Method != http.MethodGet || req.URL.Path != "/1.0" || req.URL.RawQuery != "project=fixture" {
				return
			}
			body := `{"type":"sync","status_code":200,"metadata":{"api_version":"1.0","auth":"trusted","environment":{"server_version":"7.0.2","server_clustered":false}}}`
			_, _ = io.WriteString(server, fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body))
		}()
		return client, nil
	})}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport}
	raw, ok := incusCustodyMetadata(ctx, client, "/1.0", "fixture")
	if !ok || !incusCustodyRoot(raw) || dials.Load() != 1 || requests.Load() != 1 {
		t.Fatal("the real HTTP transport did not preserve the route's reviewed deadline", dials.Load(), requests.Load())
	}
	ctx2, stop2 := context.WithTimeout(t.Context(), time.Second)
	defer stop2()
	stop() // use a fresh request to distinguish route refusal from request expiry
	if raw, ok := incusCustodyMetadata(ctx2, client, "/1.0", "fixture"); ok || len(raw) != 0 || requests.Load() != 1 {
		t.Fatal("a different request revived the expired route")
	}
}

func TestIncusCustodyHTTPDialStopsWithRouteCanceledEvenIfTransportActive(t *testing.T) {
	ctx, stop := context.WithTimeout(t.Context(), 2*time.Second)
	defer stop()
	entered, left := make(chan struct{}), make(chan struct{})
	dial := boundedIncusCustodyDial(ctx, func(got context.Context, _, _ string) (net.Conn, error) {
		close(entered)
		<-got.Done()
		close(left)
		return nil, got.Err()
	})
	go func() { _, _ = dial(t.Context(), "tcp", "ignored") }()
	select {
	case <-entered:
	case <-time.After(time.Second):
		t.Fatal("dial did not start")
	}
	stop()
	select {
	case <-left:
	case <-time.After(time.Second):
		t.Fatal("dial ignored original route cancellation")
	}
}
