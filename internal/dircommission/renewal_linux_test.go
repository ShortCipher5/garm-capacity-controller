//go:build linux

package dircommission

import (
	"context"
	"crypto/x509"
	"net/http"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func renewalFixture() HostCommissionRenewal {
	h := func(s string) string { return hash([]byte(s)) }
	old := InitialHostCommission{
		BootID: "11111111-1111-4111-8111-111111111111", ServerSPKI: h("commission"), ObserverLeaf: h("old observer"),
		Scope: Scope{
			Host: "fixture", Controller: "controller", RepositoryNumericID: 23,
			GroupID: "22222222-2222-4222-8222-222222222222", PoolID: "33333333-3333-4333-8333-333333333333",
			RepositoryID: "44444444-4444-4444-8444-444444444444",
			DomainID:     h("domain"), PolicyDigest: h("policy"), OwnerIncarnation: h("owner"),
			OwnerScopeSHA256: h("owner scope"), NativeServerKey: h("native"), RequestKey: h("request"),
			HostIdentitySHA256: h("identity"), OnboardingSHA256: h("onboarding"),
			OwnerClientLeaf: h("old client"), OwnerServerLeaf: h("old server"), BirthClientLeaf: h("old birth"),
		},
	}
	next := old
	next.ObserverLeaf = h("new observer")
	next.Scope.BirthClientLeaf = h("new birth")
	next.Scope.OwnerClientLeaf = h("new client")
	next.Scope.OwnerServerLeaf = h("new server")
	return HostCommissionRenewal{
		PlanSHA256: h("plan"), Lineage: h("lineage"), Generation: 2, WriterLeaf: h("writer"),
		Previous: old, Next: next,
	}
}

func TestHostRenewalScopeAndGeneration(t *testing.T) {
	r := renewalFixture()
	ordinary := r.Digest()
	if ordinary == "" || r.RebootDigest() != "" || ordinary != renewalFixture().Digest() {
		t.Fatal("ordinary approval must be repeatable and limited to the original boot")
	}
	r.Next.BootID = "55555555-5555-4555-8555-555555555555"
	reboot := r.RebootDigest()
	if reboot == "" || reboot == ordinary || r.Digest() != "" {
		t.Fatal("changed boot requires a separate authorization")
	}
	for name, change := range map[string]func(*HostCommissionRenewal){
		"stale":   func(x *HostCommissionRenewal) { x.Generation = 1 },
		"future":  func(x *HostCommissionRenewal) { x.Generation = 3 },
		"lineage": func(x *HostCommissionRenewal) { x.Lineage = "" },
		"plan":    func(x *HostCommissionRenewal) { x.PlanSHA256 = "" },

		"boot": func(x *HostCommissionRenewal) {
			x.Next.BootID = "malformed"
			x.Previous.BootID = x.Next.BootID
		},
		"role reuse": func(x *HostCommissionRenewal) { x.Next.ObserverLeaf = x.Previous.Scope.OwnerServerLeaf },
		"writer":     func(x *HostCommissionRenewal) { x.WriterLeaf = x.Next.Scope.BirthClientLeaf },
		"host":       func(x *HostCommissionRenewal) { x.Next.Scope.Host = "different" },
		"repository": func(x *HostCommissionRenewal) { x.Next.Scope.RepositoryNumericID++ },
		"pool":       func(x *HostCommissionRenewal) { x.Next.Scope.PoolID = x.Previous.Scope.RepositoryID },
		"policy":     func(x *HostCommissionRenewal) { x.Next.Scope.PolicyDigest = x.Previous.Scope.DomainID },
		"native":     func(x *HostCommissionRenewal) { x.Next.Scope.NativeServerKey = x.Previous.Scope.DomainID },

		"server keys": func(x *HostCommissionRenewal) {
			x.Next.ServerSPKI = x.Next.Scope.NativeServerKey
			x.Previous.ServerSPKI = x.Next.ServerSPKI
		},
	} {
		for _, x := range []HostCommissionRenewal{renewalFixture(), r} {
			change(&x)
			if x.Digest() != "" || x.RebootDigest() != "" {
				t.Errorf("invalid %s produced an approval digest", name)
			}
		}
	}
	r.Next.ObserverLeaf = r.Previous.ObserverLeaf
	if r.RebootDigest() != "" {
		t.Fatal("reboot approval retained the old observer")
	}
}

func TestRenewalObserverRejectsPreviousLeaf(t *testing.T) {
	mux := http.NewServeMux()
	srv, previous, next := testsupport.NativeTLS(t, mux)
	// Use a third, independent key for the native challenge signature.
	_, signer, _ := testsupport.NativeTLS(t, http.NotFoundHandler())
	native := signer.Certificates[0]
	native.Certificate = native.Certificate[:1]
	spki := func(raw []byte) string {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		return hash(cert.RawSubjectPublicKeyInfo)
	}
	r := renewalFixture()
	r.Previous.ObserverLeaf = hash(previous.Certificates[0].Certificate[0])
	r.Next.ObserverLeaf = hash(next.Certificates[0].Certificate[0])
	for _, claim := range []*InitialHostCommission{&r.Previous, &r.Next} {
		claim.Scope.NativeServerKey = spki(native.Certificate[0])
		claim.ServerSPKI = spki(srv.TLS.Certificates[0].Certificate[0])
	}
	if r.Digest() == "" {
		t.Fatal("invalid renewal fixture")
	}
	c := r.Next
	handler, err := Handler(c.Scope, c.ObserverLeaf, c.ServerSPKI, native, func(context.Context) (string, error) {
		return c.BootID, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mux.Handle(Path, handler)
	if _, err := Observe(t.Context(), srv.URL, c.ServerSPKI, previous, c.Scope); err == nil {
		t.Fatal("previous observer still accepted under the same CA")
	}
	if _, err := Observe(t.Context(), srv.URL, c.ServerSPKI, next, r.Previous.Scope); err == nil {
		t.Fatal("current observer accepted previous birth and owner pins")
	}
	got, err := Observe(t.Context(), srv.URL, c.ServerSPKI, next, c.Scope)
	if err != nil || !got.Valid() || got.ObserverLeaf() != c.ObserverLeaf || got.BootID() != c.BootID {
		t.Fatalf("successor was not confirmed: %v", err)
	}
}
