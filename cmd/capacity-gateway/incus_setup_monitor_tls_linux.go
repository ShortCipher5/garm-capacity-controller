//go:build linux

package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

const incusMonitorTimestampPath = "/internal/v1/tier2/held-monitor-timestamp"
const incusMonitorTLSBudget = 3 * time.Second
const incusMonitorReviewAge = 90 * time.Second

var incusMonitorTLSName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$`)

// incusMonitorTLSRoute is prepared solely from protected, independently
// commissioned Add Server target/roster authority. It is not a JSON or UI
// surface. Preparing a credential or endpoint does not establish that
// authority, and this only implements the LivePressure part of inspection.
type incusMonitorTLSRoute struct {
	address, serverName  string
	clientPin, serverPin string
	approved             enrolledmonitoring.OptIn
	authority            enrolledmonitoring.Authority
}

type incusMonitorTLSClient struct {
	route  incusMonitorTLSRoute
	config *tls.Config
}

func newIncusMonitorTLSClient(r incusMonitorTLSRoute, trust *tls.Config) (*incusMonitorTLSClient, error) {
	bad := enrolledmonitoring.ErrUnavailable
	host, port, err := net.SplitHostPort(r.address)
	ip, ipErr := netip.ParseAddr(host)
	n, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || ipErr != nil || !ip.IsLoopback() || ip.Zone() != "" || ip.Is4In6() || ip.String() != host ||
		portErr != nil || n == 0 || strconv.FormatUint(n, 10) != port ||
		!incusMonitorTLSName.MatchString(r.serverName) || !observerDashboardTLSPeerPin(r.clientPin) ||
		!observerDashboardTLSPeerPin(r.serverPin) || r.clientPin == r.serverPin ||
		r.authority == nil || !r.approved.Enabled || r.approved.Enrollment.HostID == "" ||
		r.approved.Observer.Role != enrolledmonitoring.PressureObserverRole ||
		r.approved.Observer.Mode != enrolledmonitoring.PressureObserverMode ||
		r.clientPin == r.approved.Enrollment.IncusClientSPKISHA256 || r.clientPin == r.approved.Enrollment.DaemonSPKISHA256 ||
		r.clientPin == r.approved.Observer.ClientSPKISHA256 || r.clientPin == r.approved.Observer.ServerSPKISHA256 ||
		trust == nil || trust.RootCAs == nil || trust.InsecureSkipVerify ||
		trust.VerifyPeerCertificate != nil || trust.VerifyConnection != nil || trust.GetClientCertificate != nil {
		return nil, bad
	}
	localPin, ok := observerDashboardTLSLocalPin(trust)
	if !ok || hex.EncodeToString(localPin[:]) != r.clientPin {
		return nil, bad
	}
	// Rebuild only the expected client config rather than inherit redirects,
	// custom verification, TLS session cache, or a broader credential set.
	cfg := &tls.Config{
		MinVersion: tls.VersionTLS13,
		ServerName: r.serverName, RootCAs: trust.RootCAs.Clone(),
		Certificates: []tls.Certificate{trust.Certificates[0]},
		NextProtos:   []string{"http/1.1"},
		VerifyConnection: func(state tls.ConnectionState) error {
			if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || state.DidResume {
				return bad
			}
			sum := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if hex.EncodeToString(sum[:]) != r.serverPin {
				return bad
			}
			return nil
		},
	}
	return &incusMonitorTLSClient{route: r, config: cfg}, nil
}

func (c *incusMonitorTLSClient) current(ctx context.Context) (uint64, bool) {
	if ctx.Err() != nil {
		return 0, false
	}
	r, err := c.route.authority.Current(ctx, c.route.approved.Enrollment.HostID)
	now := time.Now()
	fresh := func(t time.Time) bool { return !t.IsZero() && !t.After(now) && now.Sub(t) < incusMonitorReviewAge }
	if err != nil || !r.Allowed || r.Generation == 0 || r.Enrollment != c.route.approved.Enrollment ||
		r.Observer != c.route.approved.Observer || !fresh(r.IncusAt) || !fresh(r.ObserverAt) || ctx.Err() != nil {
		return 0, false
	}
	return r.Generation, true
}

// livePressure returns the timestamp of an already-held observation. Each
// call gets its own TLS exchange and has no target selector in the request.
// Even a valid reply is not usable through a superseded local review.
func (c *incusMonitorTLSClient) livePressure(ctx context.Context, opt enrolledmonitoring.OptIn) (enrolledmonitoring.Observer, time.Time, error) {
	deny := func() (enrolledmonitoring.Observer, time.Time, error) {
		return enrolledmonitoring.Observer{}, time.Time{}, enrolledmonitoring.ErrUnavailable
	}
	if c == nil || ctx == nil || opt != c.route.approved {
		return deny()
	}
	ctx, cancel := context.WithTimeout(ctx, incusMonitorTLSBudget)
	defer cancel()
	gen, ok := c.current(ctx)
	if !ok {
		return deny()
	}
	dialer := &net.Dialer{}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	transport := &http.Transport{
		TLSClientConfig:    c.config,
		Protocols:          protocols,
		DisableCompression: true, DisableKeepAlives: true,
		MaxResponseHeaderBytes: 4096,
		DialContext: func(ctx context.Context, netw, addr string) (net.Conn, error) {
			if netw != "tcp" || addr != c.route.address || ctx.Err() != nil {
				return nil, enrolledmonitoring.ErrUnavailable
			}
			return dialer.DialContext(ctx, netw, addr)
		},
	}
	defer transport.CloseIdleConnections()
	// RoundTrip directly cannot follow redirects. Target identity is carried
	// only by the distinct connection credential, not by an HTTP field.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+c.route.address+incusMonitorTimestampPath, nil)
	if err != nil {
		return deny()
	}
	req.Close = true
	resp, err := transport.RoundTrip(req)
	if err != nil {
		return deny()
	}
	defer resp.Body.Close()
	one := func(name, want string) bool { v := resp.Header.Values(name); return len(v) == 1 && v[0] == want }
	if resp.StatusCode != http.StatusOK || resp.ContentLength != 9 || len(resp.TransferEncoding) != 0 ||
		!one("Content-Type", "application/octet-stream") || !one("Cache-Control", "no-store") ||
		len(resp.Header.Values("Content-Encoding")) != 0 || len(resp.Header.Values("Set-Cookie")) != 0 ||
		len(resp.Header.Values("Location")) != 0 || ctx.Err() != nil {
		return deny()
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 10))
	if err != nil {
		return deny()
	}
	sample, err := observerview.ParseHeldMonitorPeerReply(raw, time.Now())
	if err != nil {
		return deny()
	}
	if next, ok := c.current(ctx); !ok || next != gen {
		return deny()
	}
	if _, err := observerview.ParseHeldMonitorPeerReply(raw, time.Now()); err != nil || ctx.Err() != nil {
		return deny()
	}
	return opt.Observer, sample, nil
}
