//go:build linux

package tier1writer

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

const fourRoutePoolD = "aaaaaaa0-aaaa-4aaa-8aaa-aaaaaaaaaaad"

type fixturePoolRoute struct {
	host, pool, repo, git string
	numeric, workflow     int64
	owner                 jobobserver.Owner
	trust, stockTLS       *tls.Config
	dispatch              *atomic.Pointer[http.Handler]
	first                 *prospectiveHostFixture
	stock                 admission.StockProviderAuthority
}

func NewFourRouteBirthFixture(t *testing.T, firstKey func(controller, group, host, pool string) string) *UnattendedFixture {
	t.Helper()
	return newUnattendedFixture(t, fixtureLayout{poolKey: firstKey})
}

func (f *activeWriterFixture) unattendedRoutes(shared bool) []fixturePoolRoute {
	a := fixturePoolRoute{host: "host-a", pool: f.poolA, repo: f.repoA, git: "repo", numeric: 30, workflow: 40, owner: f.lifecycleOwner, trust: f.dirOwnerTLS, stockTLS: f.dirStockTLSA, dispatch: &f.dirOwnerDispatch, first: f.birthHosts["host-a"], stock: f.authA}
	b := fixturePoolRoute{host: "host-b", pool: f.poolB, repo: f.repoB, git: "repo-b", numeric: 31, workflow: 41, owner: f.dirOwnerB, trust: f.dirOwnerTLSB, stockTLS: f.dirStockTLSB, dispatch: &f.dirOwnerDispatchB, first: f.birthHosts["host-b"], stock: f.authB}
	if shared {
		b.host, b.owner, b.trust, b.dispatch = a.host, a.owner, a.trust, a.dispatch
	}
	return append([]fixturePoolRoute{a, b}, f.extraRoutes...)
}

// Each pool has a distinct private daemon, epoch, actor, stock credential and
// tenant registration. Only its separately observed physical host is shared.
func (f *activeWriterFixture) addFixtureRoute(t *testing.T, base nativeapi.PolicySpec, ps nativeapi.Pool, route fixturePoolRoute) {
	t.Helper()
	digest := func(s string) string { return nativeidentity.Fingerprint([]byte(route.pool + "." + s)) }
	base.Host, base.DomainID, base.Pools = route.host, digest("domain"), map[string]nativeapi.Pool{route.pool: ps}
	policy, err := nativeapi.NewGuardedDirPolicy(base)
	if err != nil {
		t.Fatal(err)
	}
	route.first = newProspectiveHostFixture(t, f.pki)
	route.dispatch = new(atomic.Pointer[http.Handler])
	first, dispatch := route.first, route.dispatch
	epoch, scope := digest("incarnation"), digest("scope")
	s, read, principal := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !first.running.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if h := dispatch.Load(); h != nil && strings.HasPrefix(r.URL.Path, "/v1/native/dir/") {
			(*h).ServeHTTP(w, r)
			return
		}
		w.Header().Set(nativeidentity.OwnerEpochHeader, epoch)
		w.Header().Set(nativeidentity.OwnerEpochScopeHeader, scope)
		d := first.original
		switch r.URL.Path {
		case nativeidentity.Path:
			_ = json.NewEncoder(w).Encode(d)
		case nativeidentity.OwnerEpochPath:
			_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{Version: nativeidentity.OwnerEpochVersion, DomainID: d.DomainID, PolicyDigest: d.PolicyDigest, OwnerClientLeaf: d.OwnerClientLeaf, OwnerServerLeaf: d.OwnerServerLeaf, ScopeSHA256: scope, Incarnation: epoch, Challenge: r.Header.Get(nativeidentity.OwnerEpochChallengeHeader), NativeServerKey: d.NativeServerKey, NativeOrigin: d.NativeOrigin, NativeScope: d.NativeScope, NativeServerName: d.NativeServerName, NativeServerVersion: d.NativeServerVersion})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	first.original = nativeidentity.Descriptor{DomainID: base.DomainID, PolicyDigest: policy.Digest(), OwnerClientLeaf: nativeidentity.Fingerprint(principal.Certificates[0].Certificate[0]), OwnerServerLeaf: nativeidentity.Fingerprint(s.TLS.Certificates[0].Certificate[0]), NativeServerKey: first.nativeSPKI, NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + base.DomainID)), NativeScope: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + base.DomainID + "\x00default")), NativeServerName: route.host + "-private", NativeServerVersion: nativeidentity.DirIncusVersion}
	raw := first.original
	route.trust = principal.Clone()
	route.trust.RootCAs = f.pki.roots.Clone()
	ca, err := x509.ParseCertificate(principal.Certificates[0].Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	f.writer1TLS.RootCAs.AddCert(ca)
	route.owner = jobobserver.Owner{Policy: policy, Connection: nativeidentity.Configuration{Endpoint: s.URL, TLS: read, DomainID: raw.DomainID, PolicyDigest: raw.PolicyDigest, OwnerClientLeaf: raw.OwnerClientLeaf, OwnerServerLeaf: raw.OwnerServerLeaf, ExpectedOwnerEpoch: epoch, ExpectedOwnerScope: scope, StorageBackend: nativeidentity.DirStorageBackend}}
	route.stock = admission.StockProviderAuthority{Controller: f.controllerID, PoolID: route.pool, ProviderName: "stock"}
	route.stockTLS, route.stock.ClientFingerprint = f.pki.mintTLS(t, "stock-"+route.pool, true)
	f.extraRoutes = append(f.extraRoutes, route)
}

func NewConcurrentBirthFixture(t *testing.T, firstKey func(controller, group, host, pool string) string) *UnattendedFixture {
	t.Helper()
	return newUnattendedFixture(t, fixtureLayout{poolKey: firstKey, concurrent: true}, admission.Profile{Name: "heavy", CPUMillis: 3000, RAMMiB: 4096, DiskMiB: 8192})
}

func NewPreparedBirthFixture(t *testing.T, pub string) *UnattendedFixture {
	t.Helper()
	return newUnattendedFixture(t, fixtureLayout{preparationKey: pub, concurrent: true, poolKey: func(controller, group, host, pool string) string {
		return (admission.DirLaneIdentity{Controller: controller, GroupID: group, Host: host, Pool: pool, Epoch: 1}).AllocationID()
	}}, admission.Profile{Name: "heavy", CPUMillis: 3000, RAMMiB: 4096, DiskMiB: 8192})
}
