//go:build linux

package dircustody

import (
	"bytes"
	"errors"
	"os"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func TestRenewalSealRollbackAndReadback(t *testing.T) {
	h := func(s string) string { return commitment("fixture", s) }
	old := InitialHostCommission{
		BootID: "11111111-1111-4111-8111-111111111111", ServerSPKI: h("commission"), ObserverLeaf: h("old observer"),
		Scope: dircommission.Scope{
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
	review := HostCommissionRenewal{
		PlanSHA256: h("plan"), Lineage: h("lineage"), Generation: 2, WriterLeaf: h("writer"),
		Previous: old, Next: next,
	}
	for _, mode := range []string{"ordinary", "reboot"} {
		t.Run(mode, func(t *testing.T) {
			r := review
			approved := r.Digest()
			if mode == "reboot" {
				r.Next.BootID = "55555555-5555-4555-8555-555555555555"
				approved = r.RebootDigest()
			}
			if approved == "" {
				t.Fatal("invalid renewal fixture")
			}
			path := t.TempDir()
			open := func() *os.File {
				dir, err := os.Open(path)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { dir.Close() })
				return dir
			}
			dir := open()
			original := canonical(old)
			if err := writeRecord(dir, originalSeal, original); err != nil {
				t.Fatal(err)
			}
			check := func(claim InitialHostCommission, seal []byte, approval string, wantRenewed, held bool) {
				t.Helper()
				got, err := verifyApprovedCommission(dir, claim, seal, approval)
				if got != wantRenewed || held != errors.Is(err, ErrHeld) || !held && err != nil {
					t.Fatalf("renewed %t, error %v, expected renewed %t held %t", got, err, wantRenewed, held)
				}
			}
			check(old, original, "", false, false)
			// A restored original or interrupted installation is fenced by the external floor.
			check(old, original, approved, false, true)
			check(r.Next, original, approved, false, true)
			if err := writeRecord(dir, renewalSeal, canonical(r)); err != nil {
				t.Fatal(err)
			}
			if err := writeRecord(dir, renewalSeal, canonical(old)); err == nil {
				t.Fatal("successor was overwritten")
			}
			dir.Close()
			dir = open()
			raw, err := readRecord(dir, originalSeal)
			if err != nil || !bytes.Equal(raw, original) {
				t.Fatal("original commissioning record changed")
			}
			check(old, raw, approved, false, true)
			check(r.Next, raw, "", false, true)
			check(r.Next, raw, h("another plan"), false, true)
			check(r.Next, canonical(r.Next), approved, false, true)
			check(r.Next, raw, approved, true, false)
		})
	}
}
