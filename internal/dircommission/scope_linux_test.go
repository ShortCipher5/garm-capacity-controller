//go:build linux

package dircommission

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestProspectiveHostProofBindsFutureNativeKeyAndTLSAudience(t *testing.T) {
	ctx := t.Context()
	mux := http.NewServeMux()
	srv, observer, foreign := testsupport.NativeTLS(t, mux)
	native := foreign.Certificates[0]
	native.Certificate = native.Certificate[:1]
	nativeCert, _ := x509.ParseCertificate(native.Certificate[0])
	serverCert, _ := x509.ParseCertificate(srv.TLS.Certificates[0].Certificate[0])
	serverKey := hash(serverCert.RawSubjectPublicKeyInfo)
	observerLeaf := hash(observer.Certificates[0].Certificate[0])
	id := "11111111-1111-4111-8111-111111111111"
	h := func(s string) string { return strings.Repeat(s, 64) }
	scope := Scope{Controller: "one", Host: "host-a", RepositoryNumericID: 3, RepositoryID: id, GroupID: id, PoolID: id, DomainID: h("1"), PolicyDigest: h("2"), OwnerIncarnation: h("3"), OwnerScopeSHA256: h("4"), NativeServerKey: hash(nativeCert.RawSubjectPublicKeyInfo), OwnerClientLeaf: h("7"), OwnerServerLeaf: h("8"), RequestKey: h("9"), HostIdentitySHA256: h("a"), OnboardingSHA256: h("b"), BirthClientLeaf: h("c")}
	inspect := true
	serve, err := Handler(scope, observerLeaf, serverKey, native, func(context.Context) (string, error) {
		if !inspect {
			return "", ErrCommission
		}
		return id, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle(Path, serve)
	result, err := Observe(ctx, srv.URL, serverKey, observer, scope)
	if err != nil || !result.Valid() || result.Scope() != scope || result.BootID() != id || result.ServerSPKI() != serverKey {
		t.Fatal("prospective host observation unavailable", err)
	}
	changed := scope
	changed.GroupID = "22222222-2222-4222-8222-222222222222"
	for _, x := range []struct {
		key   string
		cfg   *tls.Config
		scope Scope
	}{{serverKey, foreign, scope}, {h("f"), observer, scope}, {serverKey, observer, changed}} {
		if o, err := Observe(ctx, srv.URL, x.key, x.cfg, x.scope); err == nil || o.Valid() {
			t.Fatal("wrong role, endpoint or scope yielded birth eligibility")
		}
	}
	inspect = false
	if _, err := Observe(ctx, srv.URL, serverKey, observer, scope); err == nil {
		t.Fatal("unverified current site accepted")
	}
}
