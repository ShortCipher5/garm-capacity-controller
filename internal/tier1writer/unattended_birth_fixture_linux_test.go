//go:build linux

package tier1writer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type fixtureLayout struct {
	capsule        bool
	preparationKey string
	concurrent     bool
	inventoryAge   time.Duration
	poolKey        func(controller, group, host, pool string) string
	shared         bool
	firstKey       func(controller, group, host string) string
	thirdRepoHost  string
}

type prospectiveHostFixture struct {
	running    atomic.Bool
	native     tls.Certificate
	nativeSPKI string
	original   nativeidentity.Descriptor
	birthTLS   *tls.Config
	birthLeaf  string
	observe    func(context.Context) (dircommission.Observation, error)
}

func newProspectiveHostFixture(t *testing.T, pki *writerTestPKI) *prospectiveHostFixture {
	t.Helper()
	cfg, _ := pki.mintTLS(t, "first native daemon", false)
	native := cfg.Certificates[0]
	native.Certificate = native.Certificate[:1]
	leaf, err := x509.ParseCertificate(native.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	birth, fp := pki.mintTLS(t, "host generation provisioner", true)
	return &prospectiveHostFixture{native: native, nativeSPKI: nativeidentity.Fingerprint(leaf.RawSubjectPublicKeyInfo), birthTLS: birth, birthLeaf: fp}
}

func (h *prospectiveHostFixture) commission(t *testing.T, scope dircommission.Scope, boot string) dircommission.Observation {
	t.Helper()
	mux := http.NewServeMux()
	srv, observer, _ := testsupport.NativeTLS(t, mux)
	pin := nativeidentity.Fingerprint(srv.Certificate().RawSubjectPublicKeyInfo)
	clientLeaf := nativeidentity.Fingerprint(observer.Certificates[0].Certificate[0])
	handler, err := dircommission.Handler(scope, clientLeaf, pin, h.native, func(context.Context) (string, error) { return boot, nil })
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle(dircommission.Path, handler)
	h.observe = func(ctx context.Context) (dircommission.Observation, error) {
		return dircommission.Observe(ctx, srv.URL, pin, observer, scope)
	}
	obs, err := h.observe(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	return obs
}

func (f *activeWriterFixture) commissionFirstScopes(t *testing.T, store *admission.SQLiteStore, spec *admission.Tier1ActivationSpec, layout fixtureLayout) {
	t.Helper()
	spec.ConcurrentDirPools = layout.concurrent
	if layout.preparationKey != "" {
		spec.DirPreparationKeys = map[string]string{f.poolA: layout.preparationKey}
	}
	routes := f.unattendedRoutes(layout.shared)
	for idx, route := range spec.Scopes {
		r := routes[idx]
		if r.host != route.Host || r.pool != route.PoolID {
			t.Fatal("wrong fixture scope", r.pool, route.PoolID)
		}
		h, owner := r.first, r.owner
		var key string
		if layout.poolKey != nil {
			key = layout.poolKey(f.controllerID, f.groupID, r.host, r.pool)
		} else {
			key = layout.firstKey(f.controllerID, f.groupID, r.host)
		}
		cfg := owner.Connection
		scope := dircommission.Scope{BirthClientLeaf: h.birthLeaf, Controller: f.controllerID, Host: route.Host, GroupID: route.GroupID, RepositoryID: route.RepositoryID, RepositoryNumericID: r.numeric, PoolID: route.PoolID, DomainID: cfg.DomainID, PolicyDigest: cfg.PolicyDigest, OwnerIncarnation: cfg.ExpectedOwnerEpoch, OwnerScopeSHA256: cfg.ExpectedOwnerScope, NativeServerKey: h.nativeSPKI, OwnerClientLeaf: cfg.OwnerClientLeaf, OwnerServerLeaf: cfg.OwnerServerLeaf, RequestKey: key, HostIdentitySHA256: nativeidentity.Fingerprint([]byte(route.Host)), OnboardingSHA256: strings.Repeat("1", 64)}
		observed := h.commission(t, scope, f.repoB)
		source := f.dirStockSource
		source.Pool = route.PoolID
		stock, err := stockidentity.Observe(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		profile := "small"
		if layout.concurrent && route.PoolID == f.poolB {
			if err := store.ProfileUpsert(t.Context(), "medium", 2000, 2048, 6144); err != nil {
				t.Fatal(err)
			}
			profile = "medium"
		}
		if layout.concurrent && route.PoolID == fourRoutePoolD {
			profile = "heavy"
		}
		receipt, err := store.PrepareDirBirthScope(t.Context(), observed, stock, admission.BrokerPoolProfileRequest{
			SourceIdentity: stock.SourceIdentity(), SizeProfile: profile, Authority: route.Authority, Execution: f.execImg,
		}, owner.Policy, h.birthLeaf)
		if err != nil {
			t.Fatalf("prepare first allocation on %s: %v", route.Host, err)
		}
		spec.BirthScopes = append(spec.BirthScopes, receipt)
	}
	spec.Scopes = nil
}
