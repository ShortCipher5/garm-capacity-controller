package adminview

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Optional additional gate on the admin listener. The underlying
// handler remains responsible for every bearer, role and origin check.
type OperatorSessions struct {
	ClientCA string `json:"client_ca_file"`
	Audit    string `json:"audit_file"`
	Roster   string `json:"roster_file"`
}
type operatorWindow struct {
	actor, leaf, role string
	start, end        time.Time
}

var actorPattern = regexp.MustCompile("^[a-z][a-z0-9_-]{0,47}$")

func (s OperatorSessions) load() (map[string]operatorWindow, error) {
	raw, err := securefiles.Read(s.Roster, 64<<10)
	if err != nil {
		return nil, ErrConfiguration
	}
	roster := map[string]operatorWindow{}
	actors := map[string]bool{}
	for _, line := range strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n") {
		if line == "" && len(raw) == 0 {
			break
		}
		f := strings.Split(line, " ")
		if len(f) != 5 || (f[4] != "read" && f[4] != "operate") || !actorPattern.MatchString(f[0]) || actors[f[0]] || len(roster) >= 256 || roster[f[1]].actor != "" {
			return nil, ErrConfiguration
		}
		hash, e := hex.DecodeString(f[1])
		from, a := time.Parse(time.RFC3339, f[2])
		until, b := time.Parse(time.RFC3339, f[3])
		if e != nil || len(hash) != sha256.Size || hex.EncodeToString(hash) != f[1] || a != nil || b != nil || !from.Before(until) || until.Sub(from) > 10*time.Minute {
			return nil, ErrConfiguration
		}
		actors[f[0]] = true
		roster[f[1]] = operatorWindow{f[0], f[1], f[4], from.UTC(), until.UTC()}
	}
	return roster, nil
}
func (s *OperatorSessions) Configure(c *tls.Config) error {
	if s == nil {
		return nil
	}
	if c == nil || !filepath.IsAbs(s.ClientCA) || !filepath.IsAbs(s.Roster) || s.ClientCA == s.Roster {
		return ErrConfiguration
	}
	raw, e := securefiles.Read(s.ClientCA, 1<<20)
	roots := x509.NewCertPool()
	if e != nil || !roots.AppendCertsFromPEM(raw) {
		return ErrConfiguration
	}
	if _, e = s.load(); e != nil {
		return e
	}
	if c.ClientCAs != nil && !c.ClientCAs.Equal(roots) {
		return ErrConfiguration
	}
	if !filepath.IsAbs(s.Audit) || s.Audit == s.ClientCA || s.Audit == s.Roster || !s.audit(nil) {
		return ErrConfiguration
	}
	c.ClientAuth = tls.RequireAndVerifyClientCert
	c.ClientCAs = roots
	c.SessionTicketsDisabled = true
	return nil
}
func (s OperatorSessions) identify(state *tls.ConnectionState, now time.Time) operatorWindow {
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

const operatorAuditHeader = "operator-access-v1\n"
const operatorIdle = 2 * time.Minute

// The journal is a dedicated pre-created file. Never initialize a path that
// might instead be a database, credential, or other application file.
func (s *OperatorSessions) audit(event any) bool {
	fd, e := syscall.Open(s.Audit, syscall.O_RDWR|syscall.O_APPEND|syscall.O_NONBLOCK|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "operator-access")
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
		return false
	}
	b := make([]byte, len(operatorAuditHeader))
	if _, e = f.ReadAt(b, 0); e != nil || string(b) != operatorAuditHeader {
		return false
	}
	if event == nil {
		return true
	}
	return json.NewEncoder(f).Encode(event) == nil && f.Sync() == nil
}

type operatorAccess struct {
	At                                  time.Time
	Actor, Leaf, Role, Event, Reference string
}
type operatorLogin struct {
	grant operatorWindow
	idle  time.Time
}
type operatorGate struct {
	cfg    *OperatorSessions
	mu     sync.Mutex
	logins map[string]operatorLogin
	now    func() time.Time
	next   http.Handler
}

func (s *OperatorSessions) Wrap(next http.Handler) http.Handler {
	if s == nil {
		return next
	}
	return &operatorGate{cfg: s, logins: make(map[string]operatorLogin), now: time.Now, next: next}
}

func (g *operatorGate) valid(key string, id operatorWindow, touch bool) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	l, ok := g.logins[key]
	if !ok || l.grant != id || !g.now().Before(l.idle) || !g.now().Before(id.end) {
		if ok && l.grant.leaf == id.leaf {
			delete(g.logins, key)
		}
		return false
	}
	if touch {
		l.idle = g.now().Add(operatorIdle)
		g.logins[key] = l
	}
	return true
}

func (g *operatorGate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	deny := func() { w.Header().Set("X-Operator-Session", "ended"); w.WriteHeader(http.StatusForbidden) }
	id := g.cfg.identify(r.TLS, g.now())
	if id.actor == "" {
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			leaf := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
			g.mu.Lock()
			for k, l := range g.logins {
				if l.grant.leaf == hex.EncodeToString(leaf[:]) {
					delete(g.logins, k)
				}
			}
			g.mu.Unlock()
		}
		deny()
		return
	}
	path := r.URL.Path
	if path != "/admin/session" && !strings.HasPrefix(path, "/admin/api/") {
		// Only the public console shell and static assets may load before sign-in.
		if r.Method != http.MethodGet && r.Method != http.MethodHead || !(path == "/" || path == "/admin" || path == "/admin/" || path == "/admin/index.html" || strings.HasPrefix(path, "/admin/assets/") || strings.HasPrefix(path, "/assets/")) || strings.Contains(path, "..") || r.URL.RawPath != "" {
			deny()
			return
		}
		g.next.ServeHTTP(w, r)
		return
	}
	origins := r.Header.Values("Origin")
	if len(origins) > 1 || len(origins) == 1 && origins[0] != "https://"+r.Host || r.Method != "GET" && r.Method != "HEAD" && len(origins) != 1 {
		deny()
		return
	}
	key := r.Header.Get("X-Operator-Session")
	if len(r.Header.Values("X-Operator-Session")) > 1 {
		deny()
		return
	}
	ref := rand.Text()
	record := func(event string) bool {
		return g.cfg.audit(operatorAccess{g.now().UTC(), id.actor, id.leaf, id.role, event, ref})
	}
	if path == "/admin/session" {
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.ContentLength != 0 {
			deny()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "GET" {
			w.Header().Set("X-Operator-Session", "required")
			_ = json.NewEncoder(w).Encode(map[string]any{"operator": id.actor, "role": id.role, "until": id.end})
			return
		}
		if r.Method != "POST" || len(r.Header.Values("X-Operator-Action")) != 1 {
			deny()
			return
		}
		switch r.Header.Get("X-Operator-Action") {
		case "start":
			if key != "" {
				deny()
				return
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			for k, l := range g.logins {
				if !g.now().Before(l.idle) || !g.now().Before(l.grant.end) {
					delete(g.logins, k)
				}
			}
			if len(g.logins) >= 1024 || !record("start") || g.cfg.identify(r.TLS, g.now()) != id {
				deny()
				return
			}
			key = rand.Text()
			g.logins[key] = operatorLogin{id, g.now().Add(operatorIdle)}
			_ = json.NewEncoder(w).Encode(map[string]string{"session": key})
		case "logout":
			if !g.valid(key, id, false) {
				deny()
				return
			}
			g.mu.Lock()
			for k, l := range g.logins {
				if l.grant.leaf == id.leaf {
					delete(g.logins, k)
				}
			}
			g.mu.Unlock()
			if !record("logout") {
				w.WriteHeader(503)
				return
			}
			w.WriteHeader(204)
		case "activity", "status":
			if !g.valid(key, id, r.Header.Get("X-Operator-Action") == "activity") {
				deny()
				return
			}
			w.WriteHeader(204)
		default:
			deny()
		}
		return
	}
	if !g.valid(key, id, false) || id.role == "read" && r.Method != "GET" && r.Method != "HEAD" {
		deny()
		return
	}
	method := r.Method
	switch method {
	case "GET", "HEAD", "POST", "PUT", "DELETE":
	default:
		deny()
		return
	}
	if !record(method) {
		w.WriteHeader(503)
		return
	}
	current := func() bool { return g.cfg.identify(r.TLS, g.now()) == id && g.valid(key, id, false) }
	if !current() {
		deny()
		return
	}
	r = r.Clone(r.Context())
	r.Header.Del("X-Operator-Session")
	w.Header().Set("X-Operator-Reference", ref)
	g.next.ServeHTTP(GuardCurrentResponse(w, current), r)
}
