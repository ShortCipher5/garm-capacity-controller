//go:build linux

package main

import (
	"context"
	"encoding/binary"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

const (
	observerTier2TimestampPath   = "/internal/v1/tier2/held-monitor-timestamp"
	observerTier2TimestampLen    = 9
	observerTier2TimestampBudget = 100 * time.Millisecond
)

// The configured binding is private startup state. The TLS role, exact
// reviewed physical enrollment and observer lease must be commissioned
// independently. An HTTP request may never select a host or supply a grant.
type observerTier2TimestampGrant struct {
	owner      context.Context
	clientSPKI string
	opt        enrolledmonitoring.OptIn
	review     enrolledmonitoring.Authority
}

// tier2HeldTimestampHandler exposes one of the canonical runtime's previously
// held observations only. No default startup path mounts it. The identity
// function must read the private result of verified TLS role dispatch, not
// HTTP headers, a dashboard token, or user input.
func (r *observerPressureRuntime) tier2HeldTimestampHandler(grant observerTier2TimestampGrant,
	identity func(context.Context) (string, bool)) (http.Handler, error) {
	if r == nil || len(r.hosts) != len(r.pollers) || len(r.hosts) == 0 ||
		!observerlease.Live(grant.owner) || grant.review == nil || identity == nil ||
		!observerDashboardTLSPeerPin(grant.clientSPKI) || !grant.opt.Enabled ||
		grant.opt.Enrollment.HostID == "" ||
		grant.opt.Observer.Role != enrolledmonitoring.PressureObserverRole ||
		grant.opt.Observer.Mode != enrolledmonitoring.PressureObserverMode {
		return nil, gatewayrpc.ErrConfiguration
	}
	for _, used := range []string{grant.opt.Enrollment.DaemonSPKISHA256, grant.opt.Enrollment.IncusClientSPKISHA256,
		grant.opt.Observer.ServerSPKISHA256, grant.opt.Observer.ClientSPKISHA256} {
		if !observerDashboardTLSPeerPin(used) || grant.clientSPKI == used {
			return nil, gatewayrpc.ErrConfiguration
		}
	}
	var poller *observerview.PressurePoller
	for i, host := range r.hosts {
		if host == grant.opt.Enrollment.HostID {
			if poller != nil {
				return nil, gatewayrpc.ErrConfiguration
			}
			poller = &r.pollers[i]
		}
	}
	if poller == nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	return &observerTier2TimestampHandler{grant: grant, identity: identity, poller: poller}, nil
}

type observerTier2TimestampHandler struct {
	grant    observerTier2TimestampGrant
	identity func(context.Context) (string, bool)
	poller   *observerview.PressurePoller
}

func validObserverTier2TimestampRequest(r *http.Request) bool {
	return r != nil && r.URL != nil && r.Method == http.MethodPost &&
		r.RequestURI == observerTier2TimestampPath && r.URL.Path == observerTier2TimestampPath &&
		r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery &&
		r.ContentLength == 0 && len(r.TransferEncoding) == 0 && len(r.Trailer) == 0 &&
		(r.Body == nil || r.Body == http.NoBody) && len(r.Header.Values("Authorization")) == 0 &&
		len(r.Header.Values("Cookie")) == 0
}

func (h *observerTier2TimestampHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", "0")
	if !validObserverTier2TimestampRequest(r) {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	if key, ok := h.identity(r.Context()); !ok || key != h.grant.clientSPKI {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), observerTier2TimestampBudget)
	defer cancel()
	stop := context.AfterFunc(h.grant.owner, cancel)
	defer stop()
	ctx = observerlease.With(ctx, func() bool { return observerlease.Live(h.grant.owner) })
	deadline, _ := ctx.Deadline()
	live := func() bool { return observerlease.Live(ctx) && time.Now().Before(deadline) }
	current := func() (enrolledmonitoring.Review, bool) {
		if !live() {
			return enrolledmonitoring.Review{}, false
		}
		view, err := h.grant.review.Current(ctx, h.grant.opt.Enrollment.HostID)
		return view, err == nil && view.Allowed && view.Generation > 0 &&
			view.Enrollment == h.grant.opt.Enrollment && view.Observer == h.grant.opt.Observer && live()
	}
	before, ok := current()
	if !ok {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	at, err := h.poller.CurrentHeldMonitorObservation(ctx, h.grant.opt, before.Generation)
	if err != nil || at.UnixNano() <= 0 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	var packet [observerTier2TimestampLen]byte
	packet[0] = 1
	binary.BigEndian.PutUint64(packet[1:], uint64(at.UnixNano()))
	after, ok := current()
	_, parseErr := observerview.ParseHeldMonitorPeerReply(packet[:], time.Now())
	if !ok || before != after || parseErr != nil || !live() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", "9")
	if !live() {
		w.Header().Del("Content-Type")
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(packet[:])
}
