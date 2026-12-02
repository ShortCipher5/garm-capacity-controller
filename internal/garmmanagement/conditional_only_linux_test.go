package garmmanagement

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type strictFixtureRemote struct {
	*fakeRemote
	identity string
}

func (r *strictFixtureRemote) ManagementIdentity() string { return r.identity }

func strictSettingsFixture(t *testing.T, handler http.Handler, allowWrites bool) (*Manager, *Journal, *strictFixtureRemote, string) {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c, err := garmapi.NewConditionalManagement(garmapi.ManagementConfig{
		Endpoint: server.URL, Token: "loopback-fixture-token", Trust: &tls.Config{RootCAs: roots},
		Providers: []string{"capacity"}, PoolIDs: []string{poolID}, RepositoryIDs: []string{repoID},
		ExperimentalConditionalSettings: true, AllowWrites: allowWrites,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	remote := &strictFixtureRemote{remoteFixture(), c.ManagementIdentity()}
	path := filepath.Join(privateJournalDir(t), "strict-settings.db")
	j, err := InitializeJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = j.Close() })
	m, err := NewConditional(remote, j, c)
	if err != nil {
		t.Fatal(err)
	}
	return m, j, remote, path
}

func TestConditionalOnlyPoolSettingsCommitsAndReplaysLocally(t *testing.T) {
	ctx := context.Background()
	n := newFakeConditionalNative()
	m, j, remote, _ := strictSettingsFixture(t, n, true)
	ref := garmapi.EntityRef{Kind: garmapi.EntityKindRepository, ID: repoID}
	update := garmapi.PoolUpdate{Priority: ptr(uint64(7)), MaxRunners: ptr(uint64(6)), MinIdleRunners: ptr(uint64(1))}
	for range 2 {
		got, err := m.updatePoolConditionalOnly(ctx, requestID, ref, poolID, fingerprint, update, "fixture exact tuple")
		if err != nil || got.ETag != "\"1:1\"" || got.Settings != (garmapi.PoolSettings{Priority: 7, MaxRunners: 6, MinIdleRunners: 1}) {
			t.Fatalf("authoritative result: %+v %v", got, err)
		}
	}
	history, err := j.History(ctx, 0, 10)
	var dispatch poolDispatch
	if err != nil || len(history) != 1 || history[0].State != "confirmed" || json.Unmarshal(history[0].Dispatch, &dispatch) != nil ||
		dispatch.API != conditionalOnlyDispatch || dispatch.ETag != "\"1:0\"" || dispatch.Update.MinIdleRunners == nil ||
		m.CanResolvePoolIntent(history[0]) {
		t.Fatalf("unexpected strict history: %+v %v", history, err)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.patchCalls != 1 || n.sawIfMatch != "\"1:0\"" || n.sawIdem != requestID || remote.writes != 0 || remote.reads != 1 {
		t.Fatal("the exact request was not issued once through the conditional client")
	}
}

func TestRequiresOriginalPoolSettingsReceipt(t *testing.T) {
	for _, tc := range []struct {
		name, kind, state, dispatch string
		want                        bool
	}{
		{"committed pending", "pool", "pending", conditionalOnlyDispatch, true},
		{"known unknown", "pool", "unknown", conditionalOnlyDispatch, true},
		{"confirmed", "pool", "confirmed", conditionalOnlyDispatch, false},
		{"rejected", "pool", "rejected", conditionalOnlyDispatch, false},
		{"repository", "repository", "pending", conditionalOnlyDispatch, false},
		{"legacy", "pool", "unknown", "legacy", false},
		{"experimental replay", "pool", "unknown", "conditional", false},
		{"unrecognized", "pool", "unknown", "conditional-only/v99", false},
		{"historical without dispatch", "pool", "pending", "", false},
		{"ambiguous dispatch", "pool", "pending", "malformed", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			i := Intent{Kind: tc.kind, State: tc.state}
			if tc.dispatch != "" {
				i.Dispatch = encoded(poolDispatch{
					API: tc.dispatch, ETag: `"1:0"`, Fingerprint: fingerprint,
					Update: garmapi.PoolUpdate{Priority: ptr(uint64(7))},
				})
			}
			if tc.dispatch == "malformed" {
				i.Dispatch = json.RawMessage(`{"api":"legacy","api":"conditional-only/v1","update":{"priority":7},"etag":"1","fingerprint":"changed"}`)
			}
			if got := RequiresOriginalPoolSettingsReceipt(i); got != tc.want {
				t.Fatalf("original receipt required = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestConditionalOnlyPoolSettingsRejectsWithoutWrite(t *testing.T) {
	for _, mode := range []string{"enable", "disable", "tags", "empty", "organization", "enterprise", "wrong repository", "unreviewed repo", "unreviewed pool", "endpoint mismatch", "read only", "no client", "unsafe minimum", "unsupported endpoint", "reviewed tuple drift", "legacy receipt collision"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			n := newFakeConditionalNative()
			var h http.Handler = n
			if mode == "unsupported endpoint" {
				h = http.NotFoundHandler()
			}
			m, j, remote, _ := strictSettingsFixture(t, h, mode != "read only")
			ref := garmapi.EntityRef{Kind: garmapi.EntityKindRepository, ID: repoID}
			id := poolID
			update := garmapi.PoolUpdate{Priority: ptr(uint64(7))}
			switch mode {
			case "enable":
				update.Enabled = ptr(true)
			case "disable":
				update.Enabled = ptr(false)
			case "tags":
				update.Tags = ptr([]string{})
			case "empty":
				update = garmapi.PoolUpdate{}
			case "organization":
				ref.Kind = garmapi.EntityKindOrganization
			case "enterprise":
				ref.Kind = garmapi.EntityKindEnterprise
			case "wrong repository":
				remote.pool.RepositoryID = nextID
			case "unreviewed repo":
				ref.ID = nextID
			case "unreviewed pool":
				id = nextID
			case "endpoint mismatch":
				remote.identity = "not the configured conditional destination"
			case "no client":
				m.conditional = nil
			case "unsafe minimum":
				update.MinIdleRunners = ptr(uint64(0))
			case "reviewed tuple drift":
				n.settings.Priority = 2
			case "legacy receipt collision":
				other, err := New(remote, j)
				if err != nil {
					t.Fatal(err)
				}
				if _, err = other.UpdatePool(ctx, requestID, poolID, fingerprint, update, "fixture exact tuple"); err != nil {
					t.Fatal(err)
				}
			}
			writes, reads := remote.writes, remote.reads
			if _, err := m.updatePoolConditionalOnly(ctx, requestID, ref, id, fingerprint, update, "fixture exact tuple"); err == nil {
				t.Fatal("non-qualified operation was accepted")
			}
			n.mu.Lock()
			patches := n.patchCalls
			n.mu.Unlock()
			if patches != 0 || remote.writes != writes {
				t.Fatal("a refused case reached conditional or legacy write")
			}
			switch mode {
			case "wrong repository", "unsafe minimum", "unsupported endpoint", "reviewed tuple drift":
				if remote.reads != reads+1 {
					t.Fatal("reviewed state was not verified")
				}
			default:
				if remote.reads != reads {
					t.Fatal("operation did not refuse before stock reads")
				}
			}
			hist, err := j.History(ctx, 0, 10)
			allowed := 0
			if mode == "legacy receipt collision" {
				allowed++
			}
			if err != nil || len(hist) != allowed {
				t.Fatalf("strict refusal created journal history: %+v %v", hist, err)
			}
		})
	}
}

func TestConditionalOnlyPoolSettingsHoldsAmbiguityAfterReopen(t *testing.T) {
	for _, mode := range []string{"lost committed response", "wrong tuple", "replay-only response", "fresh tuple without new revision", "conditional rejection"} {
		t.Run(mode, func(t *testing.T) {
			ctx := context.Background()
			n := newFakeConditionalNative()
			n.dropResponse, n.recordOnDrop = mode == "lost committed response", true
			var patches atomic.Int64
			var h http.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodPatch {
					n.ServeHTTP(w, r)
					return
				}
				patches.Add(1)
				w.Header().Set("ETag", "\"1:1\"")
				switch mode {
				case "lost committed response":
					n.ServeHTTP(w, r)
				case "wrong tuple":
					_ = json.NewEncoder(w).Encode(garmapi.PoolSettings{Priority: 8, MaxRunners: 4, MinIdleRunners: 1})
				case "replay-only response":
					_ = json.NewEncoder(w).Encode(map[string]string{"outcome": "applied_changed", "resulting_etag": "\"1:1\""})
				case "fresh tuple without new revision":
					w.Header().Set("ETag", "\"1:0\"")
					_ = json.NewEncoder(w).Encode(garmapi.PoolSettings{Priority: 7, MaxRunners: 4, MinIdleRunners: 1})
				case "conditional rejection":
					w.WriteHeader(http.StatusPreconditionFailed)
				}
			})
			m, j, remote, path := strictSettingsFixture(t, h, true)
			ref := garmapi.EntityRef{Kind: garmapi.EntityKindRepository, ID: repoID}
			update := garmapi.PoolUpdate{Priority: ptr(uint64(7))}
			if _, err := m.updatePoolConditionalOnly(ctx, requestID, ref, poolID, fingerprint, update, "fixture exact tuple"); !errors.Is(err, ErrOutcomeUnknown) {
				t.Fatalf("possibly dispatched response was incorrectly settled: %v", err)
			}
			if mode == "lost committed response" && n.currentSettings().Priority != 7 {
				t.Fatal("fixture did not actually commit before response loss")
			}
			if err := j.Close(); err != nil {
				t.Fatal(err)
			}
			j, err := OpenJournal(path, j.Lineage())
			if err != nil {
				t.Fatal(err)
			}
			defer j.Close()
			m, err = NewConditional(remote, j, m.conditional)
			if err != nil {
				t.Fatal(err)
			}
			if mode == "lost committed response" {
				remote.pool.Priority = n.currentSettings().Priority
				observations, err := m.ReconcilePending(ctx)
				if err != nil || len(observations) != 1 || !observations[0].MatchesDesired {
					t.Fatalf("fixture needs a matching diagnostic readback: %+v %v", observations, err)
				}
			}
			intents, err := j.Pending(ctx)
			if err != nil || len(intents) != 1 || intents[0].State != "unknown" || m.CanResolvePoolIntent(intents[0]) || !RequiresOriginalPoolSettingsReceipt(intents[0]) {
				t.Fatalf("unresolved intent did not require an independent original receipt: %+v %v", intents, err)
			}
			if _, err := m.ResolvePool(ctx, requestID); !errors.Is(err, ErrRequestConflict) {
				t.Fatalf("recovery allowed a second attempted send: %v", err)
			}
			reads := remote.reads
			for _, id := range []string{requestID, nextID} {
				if _, err := m.updatePoolConditionalOnly(ctx, id, ref, poolID, fingerprint, update, "fixture exact tuple"); !errors.Is(err, ErrBlocked) {
					t.Fatalf("unknown did not block subsequent dispatch: %v", err)
				}
			}
			if patches.Load() != 1 || remote.writes != 0 || remote.reads != reads {
				t.Fatalf("pending operation caused remote traffic: patches=%d, writes=%d", patches.Load(), remote.writes)
			}
		})
	}
}
