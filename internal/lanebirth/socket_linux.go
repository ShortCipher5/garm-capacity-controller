//go:build linux

package lanebirth

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"golang.org/x/sys/unix"
)

const route = "/v1/host-generation"

func peerUID(conn net.Conn) (uint32, error) {
	socket, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, ErrHeld
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return 0, err
	}
	var creds *unix.Ucred
	var readErr error
	err = raw.Control(func(fd uintptr) { creds, readErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || readErr != nil || creds == nil {
		return 0, ErrHeld
	}
	return creds.Uid, nil
}

type peerKey struct{}

// Serve accepts only the unprivileged enrolled host daemon's kernel peer
// identity. All paths, credentials and policy come from protected platform
// config; the caller supplies a single opaque writer request key.
func Serve(ctx context.Context, listener net.Listener, uid uint32, ready func(context.Context) error, birth func(context.Context, string) (dircustody.AllocationResult, error)) error {
	if uid == 0 || birth == nil || ready == nil {
		return ErrHeld
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/ready", func(w http.ResponseWriter, r *http.Request) {
		id, ok := r.Context().Value(peerKey{}).(uint32)
		if !ok || id != uid || r.Method != "GET" || r.URL.RawQuery != "" {
			w.WriteHeader(403)
			return
		}
		if ready(r.Context()) != nil {
			w.WriteHeader(409)
			return
		}
		w.WriteHeader(204)
	})
	mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) {
		id, ok := r.Context().Value(peerKey{}).(uint32)
		if !ok || id != uid {
			w.WriteHeader(403)
			return
		}
		if r.Method != "POST" || r.URL.RawQuery != "" {
			w.WriteHeader(405)
			return
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 512))
		dec.DisallowUnknownFields()
		var body struct {
			RequestKey string `json:"request_key"`
		}
		if dec.Decode(&body) != nil || dec.Decode(new(any)) != io.EOF {
			w.WriteHeader(400)
			return
		}
		raw, err := hex.DecodeString(body.RequestKey)
		if err != nil || len(raw) != 32 || hex.EncodeToString(raw) != body.RequestKey {
			w.WriteHeader(400)
			return
		}
		if ready(r.Context()) != nil {
			w.WriteHeader(409)
			return
		}
		result, err := birth(r.Context(), body.RequestKey)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(result)
	})
	server := http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8192, ConnContext: func(ctx context.Context, c net.Conn) context.Context {
		id, err := peerUID(c)
		if err != nil {
			return ctx
		}
		return context.WithValue(ctx, peerKey{}, id)
	}, BaseContext: func(net.Listener) context.Context { return ctx }}
	stop := context.AfterFunc(ctx, func() { server.Close() })
	defer stop()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

func localTransport(path string) *http.Transport {
	return &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var dial net.Dialer
		c, err := dial.DialContext(ctx, "unix", path)
		if err != nil {
			return nil, err
		}
		uid, err := peerUID(c)
		if err != nil || uid != 0 {
			c.Close()
			return nil, ErrHeld
		}
		return c, nil
	}}
}
func Ready(ctx context.Context, path string) error {
	t := localTransport(path)
	defer t.CloseIdleConnections()
	req, err := http.NewRequestWithContext(ctx, "GET", "http://localhost/v1/ready", nil)
	if err != nil {
		return err
	}
	cli := http.Client{Transport: t, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cli.Do(req)
	if err != nil {
		return ErrHeld
	}
	defer resp.Body.Close()
	if resp.StatusCode != 204 {
		return ErrHeld
	}
	return nil
}
func Allocate(ctx context.Context, path string, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
	var result dircustody.AllocationResult
	transport := localTransport(path)
	defer transport.CloseIdleConnections()
	body, _ := json.Marshal(map[string]string{"request_key": spec.AllocationID})
	req, err := http.NewRequestWithContext(ctx, "POST", "http://localhost"+route, bytes.NewReader(body))
	if err != nil {
		return result, err
	}
	client := http.Client{Transport: transport, Timeout: 10 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(req)
	if err != nil {
		return result, ErrHeld
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return result, ErrHeld
	}
	dec := json.NewDecoder(io.LimitReader(response.Body, 1<<16))
	if dec.Decode(&result) != nil || dec.Decode(new(any)) != io.EOF || result.Allocation.RequestKey != spec.AllocationID {
		return dircustody.AllocationResult{}, ErrHeld
	}
	return result, nil
}
