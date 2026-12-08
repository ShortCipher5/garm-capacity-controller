//go:build linux

package nativecontrol

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type delayedFreshDeadline struct {
	context.Context
	cutoff time.Time
}

func (d delayedFreshDeadline) Deadline() (time.Time, bool) { return d.cutoff, true }

func sampleFixtureScope() jobcounters.FreshScope {
	return jobcounters.FreshScope{
		Job:      cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 2, WorkflowID: 3, RunID: 4, Attempt: 1}, JobID: 7},
		RunnerID: 9, Fingerprint: strings.Repeat("a", 64),
	}
}

func writeFreshTestReply(w http.ResponseWriter, req freshSampleRequest) {
	var zero uint64
	b, _ := json.Marshal(freshSampleReply{req, jobcounters.FreshCounters{CPU: &zero}})
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func TestFreshSampleProofAndOwnerReplay(t *testing.T) {
	scope := sampleFixtureScope()
	life, cancel := context.WithCancel(t.Context())
	defer cancel()
	var handler atomic.Pointer[http.Handler]
	var count atomic.Int32
	var reject atomic.Bool
	srv, controller, other := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*handler.Load()).ServeHTTP(w, r)
	}))
	h := freshHandler(life, fingerprint(controller), scope, time.Now, func(ctx context.Context, s jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
		count.Add(1)
		if ctx.Err() != nil || s != scope || reject.Load() {
			return jobcounters.FreshCounters{}, ErrControl
		}
		// This synthetic zero checks serialization only. Real counters
		// enter through the independently qualified Producer constructor.
		var zero uint64
		return jobcounters.FreshCounters{CPU: &zero}, nil
	})
	handler.Store(&h)
	c, err := newFreshSampleReader(srv.URL, controller, nativeidentity.Fingerprint(srv.Certificate().Raw), fingerprint(controller), scope)
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now()
	got, err := c.read(t.Context())
	if err != nil || !validFreshBracket(got.from, got.to) || got.from.Before(before) || got.to.After(time.Now()) || got.value.CPU == nil || *got.value.CPU != 0 || got.value.RAM != nil {
		t.Fatalf("invalid xchg or zero/missing lost: %+v %v", got, err)
	}
	post := func(client *http.Client, req freshSampleRequest, suffix string, whitespace bool) int {
		t.Helper()
		raw, _ := json.Marshal(req)
		if whitespace {
			raw = append([]byte(" "), raw...)
		}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, srv.URL+freshSamplePath+suffix, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		res, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	req := freshSampleRequest{freshVersion, strings.Repeat("b", 64), scope}
	wrong := req
	wrong.Scope.RunnerID++
	otherClient := &http.Client{Transport: &http.Transport{TLSClientConfig: other, DisableKeepAlives: true}}
	if post(otherClient, req, "", false) == 200 || post(c.client, wrong, "", false) == 200 ||
		post(c.client, req, "?", false) == 200 || post(c.client, req, "", true) == 200 || count.Load() != 1 {
		t.Fatal("wrong role or request reached producer")
	}
	reject.Store(true)
	if post(c.client, req, "", false) == 200 || count.Load() != 2 {
		t.Fatal("fixture should fail once")
	}
	reject.Store(false)
	if post(c.client, req, "", false) == 200 || count.Load() != 2 {
		t.Fatal("failed nonce was not burned")
	}
	req.Nonce = strings.Repeat("c", 64)
	if post(c.client, req, "", false) != 200 || post(c.client, req, "", false) == 200 || count.Load() != 3 {
		t.Fatal("positive nonce replayed")
	}
	cancel()
	if got, err := c.read(t.Context()); err == nil || got != (freshSample{}) || count.Load() != 3 {
		t.Fatal("revoked owner served")
	}
}

func TestFreshSampleRejectsMismatchedAndUnboundedReplies(t *testing.T) {
	for _, mode := range []string{"nonce", "scope", "duplicate", "oversized", "empty", "redirect", "different leaf", "incomplete"} {
		t.Run(mode, func(t *testing.T) {
			scope := sampleFixtureScope()
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var calls atomic.Int32
			srv, ctl, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var req freshSampleRequest
				if !readFreshMessage(r.Body, &req) || !hash(req.Nonce) || req.Scope != scope {
					t.Error("invalid challenge")
					return
				}
				n := uint64(15)
				reply := freshSampleReply{req, jobcounters.FreshCounters{RAM: &n}}
				switch mode {
				case "nonce":
					reply.Request.Nonce = strings.Repeat("0", 64)
				case "scope":
					reply.Request.Scope.Fingerprint = strings.Repeat("b", 64)
				case "empty":
					reply.Counters.RAM = nil
				case "redirect":
					http.Redirect(w, r, freshSamplePath, http.StatusTemporaryRedirect)
					return
				}
				raw, _ := json.Marshal(reply)
				switch mode {
				case "duplicate":
					raw = append([]byte(`{"request":null,`), raw[1:]...)
				case "oversized":
					raw = bytes.Repeat(raw, freshBodyBound)
				}
				w.Header().Set("Content-Type", "application/json")
				if mode == "incomplete" {
					_, _ = w.Write(raw[:len(raw)-1])
					w.(http.Flusher).Flush()
					cancel()
					return
				}
				_, _ = w.Write(raw)
			}))
			owner := nativeidentity.Fingerprint(srv.Certificate().Raw)
			wantCalls := int32(1)
			if mode == "different leaf" {
				owner = strings.Repeat("b", 64)
				wantCalls = 0
			}
			c, err := newFreshSampleReader(srv.URL, ctl, owner, fingerprint(ctl), scope)
			if err != nil {
				t.Fatal(err)
			}
			got, err := c.read(ctx)
			if err == nil || got != (freshSample{}) || calls.Load() != wantCalls {
				t.Fatalf("invalid reply left evidence or retried: %+v %v %d", got, err, calls.Load())
			}
		})
	}
}

func TestFreshControllerCutoffWithLiveError(t *testing.T) {
	for _, mode := range []string{"inherited inclusive", "inherited past", "wall-only", "local"} {
		t.Run(mode, func(t *testing.T) {
			scope := sampleFixtureScope()
			// An injected monotonic clock crosses the deadline while the
			// real timer remains live. There is no sleep or scheduling race.
			base := time.Now().Add(time.Minute)
			delta := 250 * time.Millisecond
			var parent context.Context = t.Context()
			if mode == "local" {
				delta = freshBudget
			} else {
				until := base.Add(delta)
				if mode == "wall-only" {
					until = until.Round(0)
				}
				parent = delayedFreshDeadline{parent, until}
			}
			if mode == "inherited past" {
				delta += time.Nanosecond
			}
			var hits atomic.Int32
			srv, ctl, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				var req freshSampleRequest
				if !readFreshMessage(r.Body, &req) || r.Context().Err() != nil {
					t.Error("valid exchange not live")
					return
				}
				writeFreshTestReply(w, req)
			}))
			c, err := newFreshSampleReader(srv.URL, ctl, nativeidentity.Fingerprint(srv.Certificate().Raw), fingerprint(ctl), scope)
			if err != nil {
				t.Fatal(err)
			}
			read := func(end time.Time) (freshSample, error) {
				step := 0
				return c.readAt(parent, func() time.Time {
					step++
					switch step {
					case 1:
						return base
					case 2:
						return base.Add(time.Millisecond)
					default:
						return end
					}
				})
			}
			if s, e := read(base.Add(20 * time.Millisecond)); e != nil || s.value.CPU == nil {
				t.Fatal("before cutoff control failed", e)
			}
			if s, e := read(base.Add(delta)); e == nil || s != (freshSample{}) || hits.Load() != 2 || parent.Err() != nil {
				t.Fatalf("deadline published a proof despite live Err: %+v %v hits=%d", s, e, hits.Load())
			}
		})
	}
	now := time.Now()
	if validFreshBracket(now.Round(0), now.Add(time.Millisecond).Round(0)) {
		t.Fatal("wall-only values accepted as a monotonic bracket")
	}
}

func TestFreshOwnerCutoffWithLiveError(t *testing.T) {
	for _, mode := range []string{"request", "life", "local", "before sample"} {
		t.Run(mode, func(t *testing.T) {
			scope := sampleFixtureScope()
			base := time.Now().Add(time.Minute)
			delta := 250 * time.Millisecond
			if mode == "local" {
				delta = freshBudget
			}
			until := base.Add(delta)
			var life context.Context = t.Context()
			if mode == "life" {
				life = delayedFreshDeadline{life, until.Round(0)}
			}
			var clock, ticks, calls atomic.Int64
			var handler atomic.Pointer[http.Handler]
			srv, ctl, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if mode == "request" || mode == "before sample" {
					r = r.WithContext(delayedFreshDeadline{r.Context(), until})
				}
				(*handler.Load()).ServeHTTP(w, r)
			}))
			now := func() time.Time {
				if mode == "before sample" && ticks.Add(1) >= 3 {
					return until
				}
				return base.Add(time.Duration(clock.Load()))
			}
			h := freshHandler(life, fingerprint(ctl), scope, now, func(ctx context.Context, _ jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
				calls.Add(1)
				if d, ok := ctx.Deadline(); !ok || !d.Equal(until) || ctx.Err() != nil {
					t.Error("owner lost earliest hard deadline")
				}
				clock.Store(int64(delta))
				n := uint64(13)
				return jobcounters.FreshCounters{CPU: &n}, nil
			})
			handler.Store(&h)
			c, err := newFreshSampleReader(srv.URL, ctl, nativeidentity.Fingerprint(srv.Certificate().Raw), fingerprint(ctl), scope)
			if err != nil {
				t.Fatal(err)
			}
			want := int64(1)
			if mode == "before sample" {
				want = 0
			}
			if s, e := c.read(t.Context()); e == nil || s != (freshSample{}) || calls.Load() != want || life.Err() != nil {
				t.Fatalf("expired owner leaked sample: %+v %v reads=%d", s, e, calls.Load())
			}
		})
	}
}

func TestFreshTLSFreezesDERAndDisablesResumption(t *testing.T) {
	srv, ctl, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	cfg := ctl.Clone()
	cfg.ClientSessionCache = tls.NewLRUClientSessionCache(1)
	cfg.NameToCertificate = map[string]*tls.Certificate{"alternate": &cfg.Certificates[0]}
	if _, err := newFreshSampleReader(srv.URL, cfg, nativeidentity.Fingerprint(srv.Certificate().Raw), fingerprint(cfg), sampleFixtureScope()); err == nil {
		t.Fatal("alternate client leaf accepted")
	}
	cfg.NameToCertificate = nil
	want := fingerprint(cfg)
	r, err := newFreshSampleReader(srv.URL, cfg, nativeidentity.Fingerprint(srv.Certificate().Raw), want, sampleFixtureScope())
	if err != nil {
		t.Fatal(err)
	}
	frozen := r.client.Transport.(*http.Transport).TLSClientConfig
	cfg.Certificates[0].Certificate[0][0] ^= 1
	defer func() { cfg.Certificates[0].Certificate[0][0] ^= 1 }()
	if fingerprint(frozen) != want || frozen.Certificates[0].Leaf == nil ||
		nativeidentity.Fingerprint(frozen.Certificates[0].Leaf.Raw) != want ||
		!frozen.SessionTicketsDisabled || frozen.ClientSessionCache != nil {
		t.Fatal("client DER/resumption not frozen")
	}
	owner := srv.TLS.Clone()
	owner.NameToCertificate = map[string]*tls.Certificate{"alternate": &owner.Certificates[0]}
	if _, err := freezeFreshTLS(owner); err == nil {
		t.Fatal("alternate server leaf accepted")
	}
	owner.NameToCertificate = nil
	f, err := freezeFreshTLS(owner)
	if err != nil || !f.SessionTicketsDisabled || f.ClientSessionCache != nil {
		t.Fatal("server resumption allowed", err)
	}
	if s, err := newFreshSampleOwner(t.Context(), nil, owner, fingerprint(ctl)); err == nil || s != nil {
		t.Fatal("TLS alone qualified an absent producer")
	}
}
