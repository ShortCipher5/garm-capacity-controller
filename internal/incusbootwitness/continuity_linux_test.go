//go:build linux

package incusbootwitness

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func heldReply(t *testing.T, c *net.UnixConn, headers string, body []byte, trailing string) <-chan error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		req, err := httpReadRequest(c)
		if err != nil {
			done <- err
			return
		}
		if req != localPressureRequest {
			done <- errors.New("wrong fixed keep-alive query")
			return
		}
		_, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n%s\r\n%s%s", len(body), headers, body, trailing)
		done <- err
	}()
	return done
}

func TestHeldLocalIdentityRequiresExplicitKeepAliveFrame(t *testing.T) {
	p, root := witnessJSON(t)
	fixed := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n%s", len(root), root)
	chunked := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n%x\r\n%s\r\n0\r\n\r\n", len(root), root)
	if !readReusableIdentity(strings.NewReader(fixed), p) || !readReusableIdentity(strings.NewReader(chunked), p) {
		t.Fatal("exact keep-alive identity frame refused")
	}
	length := fmt.Sprintf("Content-Length: %d\r\n", len(root))
	const chunkHeader = "Transfer-Encoding: chunked\r\n"
	for _, c := range []struct{ name, wire string }{
		{"http10", strings.Replace(fixed, "HTTP/1.1", "HTTP/1.0", 1)},
		{"explicit close", strings.Replace(fixed, "Content-Type:", "Connection: close\r\nContent-Type:", 1)},
		{"EOF length", strings.Replace(fixed, length, "", 1)},
		{"equal duplicate length", strings.Replace(fixed, length, length+length, 1)},
		{"case-aliased duplicate length", strings.Replace(fixed, length, length+strings.ToLower(length), 1)},
		{"unequal duplicate length", strings.Replace(fixed, length, length+"Content-Length: 1\r\n", 1)},
		{"leading zero length", strings.Replace(fixed, "Content-Length: ", "Content-Length: 0", 1)},
		{"length list", strings.Replace(fixed, length, strings.TrimSpace(length)+", 1\r\n", 1)},
		{"duplicate coding", strings.Replace(chunked, chunkHeader, chunkHeader+chunkHeader, 1)},
		{"length followed by coding", strings.Replace(chunked, chunkHeader, length+chunkHeader, 1)},
		{"coding followed by length", strings.Replace(chunked, chunkHeader, chunkHeader+length, 1)},
		{"coding list", strings.Replace(chunked, "chunked\r\n", "gzip, chunked\r\n", 1)},
		{"folded framing", strings.Replace(chunked, chunkHeader, "Transfer-Encoding:\r\n chunked\r\n", 1)},
		{"folded unrelated header", strings.Replace(fixed, length, "X-Note: value\r\n\tnext\r\n"+length, 1)},
		{"bad field name", strings.Replace(fixed, length, strings.Replace(length, ":", " :", 1), 1)},
		{"LF only framing", strings.Replace(fixed, length, strings.Replace(length, "\r\n", "\n", 1), 1)},
		{"invalid value byte", strings.Replace(fixed, length, "X-Note: bad\x00\r\n"+length, 1)},
		{"oversized unrelated header", strings.Replace(fixed, length, "X-Note: "+strings.Repeat("x", maxLocalResponseHeader)+"\r\n"+length, 1)},
		{"declared trailer", strings.Replace(chunked, chunkHeader, chunkHeader+"Trailer: X-Note\r\n", 1)},
		{"undeclared terminal trailer", strings.Replace(chunked, "\r\n0\r\n\r\n", "\r\n0\r\nX-Note: actual\r\n\r\n", 1)},
		{"extra after length", fixed + "trailing data"},
		{"extra after last chunk", chunked + "trailing data"},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.wire == fixed || c.wire == chunked || readReusableIdentity(strings.NewReader(c.wire), p) {
				t.Fatal("test mutation did not occur or malformed frame admitted")
			}
		})
	}
}

func TestLocalPressureContinuityRetainsExactStreamThroughSample(t *testing.T) {
	p, root := witnessJSON(t)
	c, s := unixFixture(t)
	requirePeerPIDFD(t, c)
	done := heldReply(t, s, "", root, "")
	payload := []byte("inert fixture sample")
	sampleCalled := false
	out, err := captureLocalPressureContinuity(context.Background(), c, ownListener(), p, func(context.Context) ([]byte, error) {
		sampleCalled = true
		// Because this test holds the accepted end, a closed client writer's
		// EOF would return immediately; an owned idle stream reaches deadline.
		if err := s.SetReadDeadline(time.Now().Add(10 * time.Millisecond)); err != nil {
			return nil, err
		}
		n, e := s.Read(make([]byte, 1))
		if e, ok := e.(net.Error); n != 0 || !ok || !e.Timeout() {
			return nil, errors.New("stream not retained for the sample")
		}
		return payload, nil
	})
	if err != nil || !sampleCalled {
		t.Fatalf("could not sample while pinned listener was retained: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	rootFacts, ok := out.Incus()
	got, digest, at, sampleOK := out.LocalSample()
	sum := sha256.Sum256(payload)
	if !ok || rootFacts.Identity != p || rootFacts.Listener != ownListener() || !sampleOK ||
		string(got) != string(payload) || digest != hex.EncodeToString(sum[:]) || at.Before(rootFacts.CompletedAt) {
		t.Fatal("wrong independent local continuity receipt")
	}
	payload[0] = 'X'
	got[0] = 'Y'
	own, _, _, _ := out.LocalSample()
	if string(own) != "inert fixture sample" {
		t.Fatal("sample receipt was mutable")
	}
	if err := s.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatal("stream not closed after successful sample")
	}
}

func TestLocalPressureContinuityRefusesAClosedOrUnexpectedStream(t *testing.T) {
	p, root := witnessJSON(t)
	for _, case_ := range []struct {
		name, headers, trail         string
		closeDuring, halfCloseDuring bool
	}{
		{name: "response says close", headers: "Connection: close\r\n"},
		{name: "unexpected data", trail: "unexpected"},
		{name: "peer closed during read", closeDuring: true},
		{name: "peer write-half closed during read", halfCloseDuring: true},
	} {
		t.Run(case_.name, func(t *testing.T) {
			c, s := unixFixture(t)
			requirePeerPIDFD(t, c)
			done := heldReply(t, s, case_.headers, root, case_.trail)
			calls := 0
			out, err := captureLocalPressureContinuity(context.Background(), c, ownListener(), p, func(context.Context) ([]byte, error) {
				calls++
				if case_.closeDuring {
					_ = s.Close()
				}
				if case_.halfCloseDuring {
					if err := s.CloseWrite(); err != nil {
						t.Fatalf("fixture could not half-close the peer: %v", err)
					}
				}
				return []byte("must not emerge"), nil
			})
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			if _, _, _, ok := out.LocalSample(); ok || !errors.Is(err, ErrUnavailable) || (calls == 1) != (case_.closeDuring || case_.halfCloseDuring) {
				t.Fatalf("wrong refusal boundary: sample calls=%d error=%v", calls, err)
			}
		})
	}
}

func TestLocalPressureContinuityCancellationClosesBeforeReadReturns(t *testing.T) {
	p, root := witnessJSON(t)
	c, s := unixFixture(t)
	requirePeerPIDFD(t, c)
	reply := heldReply(t, s, "", root, "")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	entered, release := make(chan struct{}), make(chan struct{})
	defer close(release)
	done := make(chan error, 1)
	go func() {
		out, err := captureLocalPressureContinuity(ctx, c, ownListener(), p, func(context.Context) ([]byte, error) {
			close(entered)
			<-release
			return []byte("late"), nil
		})
		if _, _, _, ok := out.LocalSample(); ok {
			done <- errors.New("canceled attempt produced a receipt")
			return
		}
		done <- err
	}()
	if err := <-reply; err != nil {
		t.Fatal(err)
	}
	select {
	case <-entered:
	case err := <-done:
		t.Fatalf("capture ended before test sample: %v", err)
	case <-time.After(time.Second):
		t.Fatal("sample did not start")
	}
	cancel()
	if err := s.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if n, err := s.Read(make([]byte, 1)); n != 0 || !errors.Is(err, io.EOF) {
		t.Fatalf("cancellation failed to close retained stream before blocked sample returned: %v", err)
	}
	// Return exactly once from the injected stand-in for a draining kernel
	// read, without implying the production API launched an orphan goroutine.
	release <- struct{}{}
	select {
	case err := <-done:
		if !errors.Is(err, ErrUnavailable) {
			t.Fatalf("canceled sample result: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("released sample failed to return")
	}
}
