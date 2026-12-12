//go:build linux

package dirintake

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"time"
)

// NewContinuityReadServer admits only the enrolled broker and writer readers.
// Its provider must hold the live enforcement boundary. The wire operation
// cannot provision, bind, advance, revoke, or recreate a lease.
func NewContinuityReadServer(address string, conf *tls.Config, brokerSPKI, writerSPKI string, read ContinuityProvider) (*http.Server, error) {
	pinned, own := exactTLS(conf)
	if pinned == nil || !validAuthorityAddr(address) || read == nil ||
		!validHex32(brokerSPKI) || !validHex32(writerSPKI) ||
		own == brokerSPKI || own == writerSPKI || brokerSPKI == writerSPKI {
		return nil, ErrContinuityBroken
	}
	pinned.ClientAuth, pinned.ClientCAs = tls.RequireAndVerifyClientCert, pinned.RootCAs
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		peer := verifiedPeerKey(&state)
		if peer != brokerSPKI && peer != writerSPKI {
			return ErrContinuityBroken
		}
		return nil
	}
	srv := &http.Server{
		Addr: address, TLSConfig: pinned, ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
	}
	srv.SetKeepAlivesEnabled(false)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		peer := verifiedPeerKey(r.TLS)
		if (peer != brokerSPKI && peer != writerSPKI) || r.Method != http.MethodPost ||
			r.URL.Path != RouteReadContinuity || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.Header.Get("Content-Type") != "application/json" || r.ContentLength < 1 || r.ContentLength > maxFenceBodyBytes {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, maxFenceBodyBytes+1))
		var request ContinuityRequest
		if err != nil || len(raw) > maxFenceBodyBytes || json.Unmarshal(raw, &request) != nil || !request.valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		canonical, err := json.Marshal(request)
		if err != nil || !bytes.Equal(raw, canonical) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result, err := read(r.Context(), request)
		if err != nil || r.Context().Err() != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		raw, err = json.Marshal(result)
		if err != nil || len(raw) > maxFenceBodyBytes {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	return srv, nil
}

// NewBrokerRelayListener wraps only the broker's HTTP proxy listener. The
// capsule guardian is its sole authorized TLS client, distinct from the
// broker's control-plane readers and the guest's name-constrained CA.
func NewBrokerRelayListener(ln net.Listener, conf *tls.Config, guardianSPKI string) (net.Listener, error) {
	pinned, own := exactTLS(conf)
	if ln == nil || pinned == nil || !validAuthorityAddr(ln.Addr().String()) || !validHex32(guardianSPKI) || guardianSPKI == own {
		return nil, ErrContinuityBroken
	}
	pinned.ClientAuth, pinned.ClientCAs = tls.RequireAndVerifyClientCert, pinned.RootCAs
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedPeerKey(&state) != guardianSPKI {
			return ErrContinuityBroken
		}
		return nil
	}
	return tls.NewListener(ln, pinned), nil
}

// NewBrokerRelayDialer pins the only upstream the guardian will dial. No
// destination, DNS redirect, socket, or descriptor from the guest is used.
func NewBrokerRelayDialer(address string, conf *tls.Config, serverSPKI string) (*tls.Dialer, error) {
	pinned, own := exactTLS(conf)
	if pinned == nil || !validAuthorityAddr(address) || !validHex32(serverSPKI) || serverSPKI == own {
		return nil, ErrContinuityBroken
	}
	host, _, _ := net.SplitHostPort(address)
	pinned.ServerName = host
	pinned.VerifyConnection = func(state tls.ConnectionState) error {
		if verifiedPeerKey(&state) != serverSPKI {
			return ErrContinuityBroken
		}
		return nil
	}
	return &tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: pinned}, nil
}
