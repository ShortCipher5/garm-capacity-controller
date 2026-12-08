package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"regexp"
	"sort"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type observerDashboardTLSRole string

const (
	observerTLSDashboard    observerDashboardTLSRole = "dashboard-server"
	observerTLSStock        observerDashboardTLSRole = "stock-reader"
	observerTLSMetrics      observerDashboardTLSRole = "incus-metrics"
	observerTLSReportedPool observerDashboardTLSRole = "incus-reported-pool"
)

type observerDashboardTLSSlot struct {
	role observerDashboardTLSRole
	id   string
}

type observerDashboardTLSBinding struct {
	files                          securefiles.TLSFiles
	endpoint, name, peerPin, scope string
}

type observerDashboardTLSIdentity struct {
	slot     observerDashboardTLSSlot
	localPin string
	// This is an expectation from the exact observer config, not a remote
	// measurement. A trusted enrollment or matching authenticated handshake
	// must supply peer evidence; the TLS snapshot performs no network calls.
	expectedPeerPin string
}

type observerDashboardTLSCredential struct {
	identity observerDashboardTLSIdentity
	config   *tls.Config
}

// observerDashboardTLSSnapshot keeps the TLS objects and their identities
// together. It is not proof of independent approval or of inventory SSH
// reservations. Private key bytes are not exposed as reservation evidence.
type observerDashboardTLSSnapshot struct {
	plan        map[observerDashboardTLSSlot]observerDashboardTLSBinding
	credentials map[observerDashboardTLSSlot]observerDashboardTLSCredential
}

type observerDashboardTLSLoader func(securefiles.TLSFiles) (*tls.Config, error)

var observerDashboardTLSSlotID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)

func observerDashboardTLSPlan(c observerDashboardConfig) (map[observerDashboardTLSSlot]observerDashboardTLSBinding, error) {
	if len(c.Metrics) > 8 || len(c.IncusReportedPools) > 8 {
		return nil, gatewayrpc.ErrConfiguration
	}
	plan := map[observerDashboardTLSSlot]observerDashboardTLSBinding{
		{role: observerTLSDashboard}: {files: c.ServerTLS, endpoint: c.Listen},
		{role: observerTLSStock}:     {files: c.Stock.ClientTLS, endpoint: c.Stock.Endpoint, name: c.Stock.ServerName, peerPin: c.Stock.ServerKeyPin, scope: c.Stock.Controller},
	}
	for id, row := range c.Metrics {
		if !observerDashboardTLSSlotID.MatchString(id) {
			return nil, gatewayrpc.ErrConfiguration
		}
		plan[observerDashboardTLSSlot{role: observerTLSMetrics, id: id}] = observerDashboardTLSBinding{
			files: row.ClientTLS, endpoint: row.Endpoint, name: row.ServerName, peerPin: row.ServerKeyPin, scope: row.Project,
		}
	}
	for id, row := range c.IncusReportedPools {
		if !observerDashboardTLSSlotID.MatchString(id) {
			return nil, gatewayrpc.ErrConfiguration
		}
		plan[observerDashboardTLSSlot{role: observerTLSReportedPool, id: id}] = observerDashboardTLSBinding{
			files: row.ClientTLS, endpoint: row.Endpoint, name: row.ServerName, peerPin: row.ServerKeyPin, scope: row.Pool,
		}
	}
	return plan, nil
}

func observerDashboardTLSLocalPin(c *tls.Config) ([sha256.Size]byte, bool) {
	if c == nil || len(c.Certificates) != 1 || len(c.Certificates[0].Certificate) == 0 {
		return [sha256.Size]byte{}, false
	}
	leaf, err := x509.ParseCertificate(c.Certificates[0].Certificate[0])
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(leaf.RawSubjectPublicKeyInfo), true
}

func observerDashboardTLSPeerPin(pin string) bool {
	if len(pin) != sha256.Size*2 {
		return false
	}
	raw, err := hex.DecodeString(pin)
	if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != pin {
		return false
	}
	return [sha256.Size]byte(raw) != ([sha256.Size]byte{})
}

// prepareObserverDashboardTLS loads every configured TLS role once, without
// opening a listener, dialling an endpoint, or granting pressure authority.
func prepareObserverDashboardTLS(c observerDashboardConfig) (*observerDashboardTLSSnapshot, error) {
	return loadObserverDashboardTLSSnapshot(c, securefiles.LoadTLS)
}

func loadObserverDashboardTLSSnapshot(c observerDashboardConfig, load observerDashboardTLSLoader) (*observerDashboardTLSSnapshot, error) {
	bad := gatewayrpc.ErrConfiguration
	plan, err := observerDashboardTLSPlan(c)
	if err != nil || load == nil {
		return nil, bad
	}
	for slot, bind := range plan {
		if bind.files.CA == "" || bind.files.Certificate == "" || bind.files.Key == "" ||
			bind.endpoint == "" || (slot.role != observerTLSDashboard && !observerDashboardTLSPeerPin(bind.peerPin)) {
			return nil, bad
		}
	}
	out := &observerDashboardTLSSnapshot{plan: plan, credentials: make(map[observerDashboardTLSSlot]observerDashboardTLSCredential, len(plan))}
	used := make(map[[sha256.Size]byte]bool, len(plan))
	for slot, bind := range plan {
		config, err := load(bind.files)
		pin, ok := observerDashboardTLSLocalPin(config)
		if err != nil || !ok || used[pin] {
			return nil, bad
		}
		used[pin] = true
		out.credentials[slot] = observerDashboardTLSCredential{
			identity: observerDashboardTLSIdentity{slot: slot, localPin: hex.EncodeToString(pin[:]), expectedPeerPin: bind.peerPin},
			config:   config,
		}
	}
	return out, nil
}

// identities returns detached public evidence for future comparison with
// explicitly approved reservation slots. It never exports TLS objects and
// does not assert coverage outside these concrete TLS roles.
func (s *observerDashboardTLSSnapshot) identities() []observerDashboardTLSIdentity {
	if s == nil {
		return nil
	}
	out := make([]observerDashboardTLSIdentity, 0, len(s.credentials))
	for _, row := range s.credentials {
		out = append(out, row.identity)
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].slot, out[j].slot
		return a.role < b.role || (a.role == b.role && a.id < b.id)
	})
	return out
}

func (s *observerDashboardTLSSnapshot) matches(c observerDashboardConfig) bool {
	if s == nil {
		return false
	}
	plan, err := observerDashboardTLSPlan(c)
	if err != nil || len(plan) != len(s.plan) || len(plan) != len(s.credentials) {
		return false
	}
	for slot, bind := range plan {
		row, ok := s.credentials[slot]
		if s.plan[slot] != bind || !ok || row.config == nil {
			return false
		}
	}
	return true
}

func loadObserverDashboardTLS(slot observerDashboardTLSSlot, files securefiles.TLSFiles, snapshot *observerDashboardTLSSnapshot) (*tls.Config, error) {
	if snapshot == nil {
		return securefiles.LoadTLS(files)
	}
	row, ok := snapshot.credentials[slot]
	if !ok || row.config == nil || snapshot.plan[slot].files != files {
		return nil, gatewayrpc.ErrConfiguration
	}
	// Never fall back to disk for a partial or changed prepared set.
	return row.config.Clone(), nil
}

const observerTimestampTLSPath = "/internal/v1/tier2/held-monitor-timestamp"

type observerTimestampTLSContextKey struct{}

func observerTimestampTLSIdentity(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	pin, ok := ctx.Value(observerTimestampTLSContextKey{}).(string)
	return pin, ok && observerDashboardTLSPeerPin(pin)
}

type observerTimestampTLS struct {
	config    *tls.Config
	clientPin string
}

// Opt-in only. This local configuration neither creates a listener nor
// changes the ordinary dashboard's bearer check.
func prepareObserverTimestampTLS(server *tls.Config, clientCA *x509.CertPool, clientPin string, reservedPins []string) (*observerTimestampTLS, error) {
	local, ok := observerDashboardTLSLocalPin(server)
	if !ok || clientCA == nil || len(clientCA.Subjects()) == 0 || !observerDashboardTLSPeerPin(clientPin) ||
		clientPin == hex.EncodeToString(local[:]) || clientCA.Equal(server.RootCAs) ||
		server.ClientAuth != tls.NoClientCert || server.ClientCAs != nil || server.GetConfigForClient != nil ||
		server.GetCertificate != nil || server.VerifyConnection != nil || server.VerifyPeerCertificate != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	for _, pin := range reservedPins {
		if !observerDashboardTLSPeerPin(pin) || pin == clientPin {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	cfg := server.Clone()
	cfg.ClientCAs = clientCA.Clone()
	cfg.ClientAuth = tls.VerifyClientCertIfGiven
	cfg.SessionTicketsDisabled = true
	ordinaryRoots := server.RootCAs
	if ordinaryRoots != nil {
		ordinaryRoots = ordinaryRoots.Clone()
	}
	cfg.VerifyConnection = func(state tls.ConnectionState) error {
		if len(state.PeerCertificates) == 0 {
			return nil
		}
		if !observerTimestampVerifiedPeer(&state, clientPin, time.Now()) {
			return gatewayrpc.ErrConfiguration
		}
		// Also refuse a timestamp credential chaining to the dashboard's
		// separately configured ordinary roots (even overlapping CA pools).
		if ordinaryRoots != nil {
			intermediates := x509.NewCertPool()
			for _, cert := range state.PeerCertificates[1:] {
				intermediates.AddCert(cert)
			}
			if _, err := state.PeerCertificates[0].Verify(x509.VerifyOptions{
				Roots: ordinaryRoots, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
			}); err == nil {
				return gatewayrpc.ErrConfiguration
			}
		}
		return nil
	}
	return &observerTimestampTLS{config: cfg, clientPin: clientPin}, nil
}

func observerTimestampVerifiedPeer(state *tls.ConnectionState, pin string, now time.Time) bool {
	if state == nil || state.Version < tls.VersionTLS13 || state.DidResume || len(state.PeerCertificates) == 0 {
		return false
	}
	leaf := state.PeerCertificates[0]
	sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	if hex.EncodeToString(sum[:]) != pin || leaf.IsCA ||
		len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth || len(leaf.UnknownExtKeyUsage) != 0 {
		return false
	}
	for _, chain := range state.VerifiedChains {
		if len(chain) < 2 || !chain[0].Equal(leaf) {
			continue
		}
		current := true
		for depth, cert := range chain {
			if now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) ||
				(depth > 0 && sha256.Sum256(cert.RawSubjectPublicKeyInfo) == sum) {
				current = false
				break
			}
		}
		if current {
			return true
		}
	}
	return false
}

func denyObserverTimestampTLS(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(http.StatusNotFound)
}

func (role *observerTimestampTLS) route(dashboard, timestamp http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || !r.TLS.HandshakeComplete {
			denyObserverTimestampTLS(w)
			return
		}
		if len(r.TLS.PeerCertificates) == 0 {
			if r.URL.Path == observerTimestampTLSPath || dashboard == nil {
				denyObserverTimestampTLS(w)
				return
			}
			dashboard.ServeHTTP(w, r)
			return
		}
		if role == nil || timestamp == nil || r.Method != http.MethodPost ||
			r.RequestURI != observerTimestampTLSPath || r.URL.Path != observerTimestampTLSPath ||
			!observerTimestampVerifiedPeer(r.TLS, role.clientPin, time.Now()) {
			denyObserverTimestampTLS(w)
			return
		}
		ctx := context.WithValue(r.Context(), observerTimestampTLSContextKey{}, role.clientPin)
		timestamp.ServeHTTP(w, r.WithContext(ctx))
	})
}
