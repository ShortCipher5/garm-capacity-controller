package main

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"log"
	"net/http"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Optional additional gate on the standalone admin listener. The underlying
// handler remains responsible for every bearer, role and origin check.
type operatorSessions struct {
	ClientCA string `json:"client_ca_file"`
	Roster   string `json:"roster_file"`
}
type operatorWindow struct {
	actor      string
	start, end time.Time
}

var actorPattern = regexp.MustCompile("^[a-z][a-z0-9_-]{0,47}$")

func (s operatorSessions) load() (map[string]operatorWindow, error) {
	raw, err := securefiles.Read(s.Roster, 64<<10)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	roster := map[string]operatorWindow{}
	actors := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" && len(raw) == 0 {
			break
		}
		f := strings.Split(line, " ")
		if len(f) != 4 || !actorPattern.MatchString(f[0]) || actors[f[0]] || len(roster) >= 256 || roster[f[1]].actor != "" {
			return nil, adminview.ErrConfiguration
		}
		hash, e := hex.DecodeString(f[1])
		from, a := time.Parse(time.RFC3339, f[2])
		until, b := time.Parse(time.RFC3339, f[3])
		if e != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != f[1] || a != nil || b != nil || !from.Before(until) || until.Sub(from) > 10*time.Minute {
			return nil, adminview.ErrConfiguration
		}
		actors[f[0]] = true
		roster[f[1]] = operatorWindow{f[0], from, until}
	}
	return roster, nil
}
func (s *operatorSessions) configure(c *tls.Config) error {
	if s == nil {
		return nil
	}
	if c == nil || !filepath.IsAbs(s.ClientCA) || !filepath.IsAbs(s.Roster) || s.ClientCA == s.Roster {
		return adminview.ErrConfiguration
	}
	raw, e := securefiles.Read(s.ClientCA, 1<<20)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(raw) {
		return adminview.ErrConfiguration
	}
	if _, e = s.load(); e != nil {
		return e
	}
	c.ClientAuth = tls.RequireAndVerifyClientCert
	c.ClientCAs = roots
	c.SessionTicketsDisabled = true
	return nil
}
func (s operatorSessions) identify(state *tls.ConnectionState, now time.Time) operatorWindow {
	if state == nil || state.Version != tls.VersionTLS13 || len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 {
		return operatorWindow{}
	}
	chain := state.VerifiedChains[0]
	if len(chain) == 0 || !chain[0].Equal(state.PeerCertificates[0]) {
		return operatorWindow{}
	}
	for _, cert := range chain {
		if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
			return operatorWindow{}
		}
	}
	digest := sha256.Sum256(chain[0].Raw)
	roster, e := s.load()
	w := roster[hex.EncodeToString(digest[:])]
	if e != nil || now.Before(w.start) || !now.Before(w.end) {
		return operatorWindow{}
	}
	return w
}
func (s *operatorSessions) wrap(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := s.identify(r.TLS, time.Now())
		if id.actor == "" {
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/admin/api/") {
			log.Printf("standalone admin request actor=%s write=%t", id.actor, r.Method != http.MethodGet)
		}
		next.ServeHTTP(adminview.GuardCurrentResponse(w, func() bool { return s.identify(r.TLS, time.Now()) == id }), r)
	})
}
