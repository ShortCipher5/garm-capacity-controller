//go:build linux

package main

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type writerJobUsageDashboardConfig struct {
	OperatorSessions *adminview.OperatorSessions `json:"operator_sessions,omitempty"`
	Listen           string                      `json:"listen"`
	Token            string                      `json:"token_file"`
	Assets           string                      `json:"assets"`
	TLS              securefiles.TLSFiles        `json:"tls"`
}

func (c writerJobUsageDashboardConfig) valid() bool {
	host, port, err := net.SplitHostPort(c.Listen)
	return err == nil && port != "" && net.ParseIP(host).IsLoopback() &&
		filepath.IsAbs(c.Token) && filepath.IsAbs(c.Assets) &&
		c.TLS.Certificate != "" && c.TLS.Key != ""
}

// The existing admin UI runs on a separate loopback TLS listener with its
// own owner read token. Its configured usage repositories were validated
// against the canonical writer routes before any publication.
func startWriterJobUsageDashboard(usage *writerJobUsage, cfg writerJobUsageDashboardConfig) (func(), error) {
	return startWriterDashboard(cfg, usage.store, usage.snapshot, false, nil, func(h *adminview.Handler, token string) (http.Handler, error) {
		return readOnlyUsageDashboard(h, token, usage.current), nil
	})
}

// The service owns the only writable active ledger. Both dashboards read through
// that same store and install different HTTP authorization boundaries.
func startWriterDashboard(cfg writerJobUsageDashboardConfig, store *admission.SQLiteStore, snapshot *adminview.CIHealthSnapshot, provision bool, operatorRoots *x509.CertPool, wrap func(*adminview.Handler, string) (http.Handler, error)) (func(), error) {
	if !cfg.valid() {
		return nil, errConfig
	}
	key, err := securefiles.Read(cfg.Token, 256)
	if err != nil {
		return nil, err
	}
	token := strings.TrimSpace(string(key))
	clear(key)
	tlsCreds, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return nil, err
	}
	assets, err := os.OpenRoot(cfg.Assets)
	if err != nil {
		return nil, err
	}
	handler, err := adminview.New(store, token, assets, provision)
	if err != nil || snapshot != nil && handler.SetCIHealthSnapshot(snapshot) != nil {
		_ = assets.Close()
		return nil, errConfig
	}
	guarded, err := wrap(handler, token)
	if err != nil {
		_ = assets.Close()
		return nil, err
	}
	listener, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		_ = assets.Close()
		return nil, err
	}
	listenerTLS := &tls.Config{Certificates: tlsCreds.Certificates, MinVersion: tls.VersionTLS13}
	if operatorRoots != nil {
		listenerTLS.ClientCAs = operatorRoots
		listenerTLS.ClientAuth = tls.VerifyClientCertIfGiven
	}
	if err := cfg.OperatorSessions.Configure(listenerTLS); err != nil {
		_ = listener.Close()
		_ = assets.Close()
		return nil, errConfig
	}
	guarded = cfg.OperatorSessions.Wrap(guarded)
	server := &http.Server{
		Handler:           guarded,
		TLSConfig:         listenerTLS,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second,
		WriteTimeout: 15 * time.Second, IdleTimeout: time.Minute, MaxHeaderBytes: 16 << 10,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = server.ServeTLS(listener, "", "")
	}()
	stop := func() {
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if server.Shutdown(shutdown) != nil {
			_ = server.Close()
		}
		<-done
		_ = assets.Close()
	}
	return stop, nil
}

func readOnlyUsageDashboard(handler http.Handler, token string, current func(context.Context) bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		switch r.URL.Path {
		case "/admin/api/v1/overview", "/admin/api/v1/ci-health":
			if r.TLS == nil || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			values := r.Header.Values("Authorization")
			if len(values) != 1 || subtle.ConstantTimeCompare([]byte(values[0]), []byte("Bearer "+token)) != 1 {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			if !current(r.Context()) {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			w = adminview.GuardCurrentResponse(w, func() bool {
				return r.Context().Err() == nil && current(r.Context())
			})
			if r.URL.Path == "/admin/api/v1/overview" {
				if r.Method != http.MethodGet {
					w.WriteHeader(http.StatusMethodNotAllowed)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("X-Content-Type-Options", "nosniff")
				_, _ = w.Write([]byte("{\"mode\":\"ci-health-only\",\"ci_health_available\":true}\n"))
				return
			}
		default:
			if r.URL.Path != "/" && !strings.HasPrefix(r.URL.Path, "/assets/") {
				w.WriteHeader(http.StatusNotFound)
				return
			}
		}
		handler.ServeHTTP(w, r)
	})
}
