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

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type fixtureLayout struct {
	shared   bool
	firstKey func(controller, group, host string) string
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
	for idx, route := range spec.Scopes {
		h := f.birthHosts[route.Host]
		owner := f.lifecycleOwner
		if idx == 1 {
			owner = f.dirOwnerB
		}
		cfg := owner.Connection
		scope := dircommission.Scope{BirthClientLeaf: h.birthLeaf, Controller: f.controllerID, Host: route.Host, GroupID: route.GroupID, RepositoryID: route.RepositoryID, RepositoryNumericID: int64(30 + idx), PoolID: route.PoolID, DomainID: cfg.DomainID, PolicyDigest: cfg.PolicyDigest, OwnerIncarnation: cfg.ExpectedOwnerEpoch, OwnerScopeSHA256: cfg.ExpectedOwnerScope, NativeServerKey: h.nativeSPKI, OwnerClientLeaf: cfg.OwnerClientLeaf, OwnerServerLeaf: cfg.OwnerServerLeaf, RequestKey: layout.firstKey(f.controllerID, f.groupID, route.Host), HostIdentitySHA256: nativeidentity.Fingerprint([]byte(route.Host)), OnboardingSHA256: strings.Repeat("1", 64)}
		observed := h.commission(t, scope, f.repoB)
		source := f.dirStockSource
		source.Pool = route.PoolID
		stock, err := stockidentity.Observe(t.Context(), source)
		if err != nil {
			t.Fatal(err)
		}
		receipt, err := store.PrepareDirBirthScope(t.Context(), observed, stock, admission.BrokerPoolProfileRequest{
			SourceIdentity: stock.SourceIdentity(), SizeProfile: "small", Authority: route.Authority, Execution: f.execImg,
		}, owner.Policy, h.birthLeaf)
		if err != nil {
			t.Fatalf("prepare first allocation on %s: %v", route.Host, err)
		}
		spec.BirthScopes = append(spec.BirthScopes, receipt)
	}
	spec.Scopes = nil
}
