//go:build linux

package dircustody

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
)

func continuationReviewFixture(t *testing.T) HostCommissionRenewal {
	t.Helper()
	h := func(v int) string { return fmt.Sprintf("%064x", v) }
	original := InitialHostCommission{
		Scope: dircommission.Scope{
			BirthClientLeaf: h(1), Host: "pilot-a", Controller: "controller",
			GroupID:      "00000000-0000-0000-0000-000000000001",
			RepositoryID: "00000000-0000-0000-0000-000000000002", RepositoryNumericID: 42,
			PoolID:   "00000000-0000-0000-0000-000000000003",
			DomainID: h(2), PolicyDigest: h(3), OwnerIncarnation: h(4),
			OwnerScopeSHA256: h(5), NativeServerKey: h(6), OwnerClientLeaf: h(7),
			OwnerServerLeaf: h(8), RequestKey: h(9), HostIdentitySHA256: h(10),
			OnboardingSHA256: h(11),
		},
		BootID: "00000000-0000-0000-0000-000000000004", ServerSPKI: h(12), ObserverLeaf: h(13),
	}
	next := original
	next.Scope.BirthClientLeaf, next.Scope.OwnerClientLeaf, next.Scope.OwnerServerLeaf, next.ObserverLeaf = h(14), h(15), h(16), h(17)
	r := HostCommissionRenewal{PlanSHA256: h(18), Lineage: h(19), Generation: 2, WriterLeaf: h(20), Previous: original, Next: next}
	if r.Digest() == "" {
		t.Fatal("invalid fixture")
	}
	return r
}

func TestLockedHostRenewalStatusExactStates(t *testing.T) {
	r := continuationReviewFixture(t)
	digest := r.Digest()
	other := r
	other.PlanSHA256 = fmt.Sprintf("%064x", 21)
	tests := []struct {
		name         string
		floor        string
		successorRaw []byte
		wantFloor    string
		wantNext     string
		wantErr      bool
	}{
		{name: "untouched"},
		{name: "permanent floor only", floor: digest, wantFloor: digest},
		{name: "matching floor and successor", floor: digest, successorRaw: canonical(r), wantFloor: digest, wantNext: digest},
		{name: "orphaned successor", successorRaw: canonical(r), wantErr: true},
		{name: "conflicting floor", floor: other.Digest(), wantErr: true},
		{name: "different plan successor", floor: digest, successorRaw: canonical(other), wantErr: true},
		{name: "noncanonical successor", floor: digest, successorRaw: append(canonical(r), '\n'), wantErr: true},
		{name: "corrupt successor", floor: digest, successorRaw: []byte("{"), wantErr: true},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := t.TempDir()
			putStatusFile(t, path, originalSeal, canonical(r.Previous))
			if tc.successorRaw != nil {
				putStatusFile(t, path, renewalSeal, tc.successorRaw)
			}
			before := statusFileSnapshot(t, path)
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			entries, err := dir.Readdirnames(3)
			if err != nil {
				t.Fatal(err)
			}
			start := time.Now().UTC().Unix()
			got, err := readLockedHostRenewalStatus(context.Background(), dir, r.Next, r, digest, canonical(r.Previous), entries, func(c InitialHostCommission) (string, error) {
				if c != r.Next {
					t.Fatal("floor lookup not scoped to exact current claim")
				}
				return tc.floor, nil
			})
			if tc.wantErr {
				if !errors.Is(err, ErrHeld) || got != (HostCommissionRenewalStatus{}) {
					t.Fatalf("want fail-closed status, got %+v %v", got, err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if got.Host != r.Next.Scope.Host || got.BootID != r.Next.BootID || got.PoolID != r.Next.Scope.PoolID ||
					got.HostIdentitySHA256 != r.Next.Scope.HostIdentitySHA256 || got.ReviewSHA256 != digest ||
					got.FloorSHA256 != tc.wantFloor || got.SuccessorSHA256 != tc.wantNext || got.Installed != (tc.wantNext != "") ||
					got.ObservedUnix < start || got.ObservedUnix > time.Now().UTC().Unix() {
					t.Fatalf("incorrect status: %+v", got)
				}
			}
			if after := statusFileSnapshot(t, path); !reflect.DeepEqual(before, after) {
				t.Fatalf("status read changed journal bytes or entries")
			}
		})
	}
}

func TestLockedHostRenewalStatusRefusesChangedEvidence(t *testing.T) {
	r := continuationReviewFixture(t)
	digest := r.Digest()
	tests := []string{"original missing", "original mismatched", "unexpected journal file", "successor symlink", "floor changes", "floor read fails", "cancelled", "claim changed", "digest changed"}
	for _, name := range tests {
		t.Run(name, func(t *testing.T) {
			path := t.TempDir()
			if name != "original missing" {
				raw := canonical(r.Previous)
				if name == "original mismatched" {
					raw = canonical(r.Next)
				}
				putStatusFile(t, path, originalSeal, raw)
			}
			if name == "unexpected journal file" {
				putStatusFile(t, path, "unexpected.json", []byte("{}"))
			}
			if name == "successor symlink" {
				if err := os.Symlink(originalSeal, filepath.Join(path, renewalSeal)); err != nil {
					t.Fatal(err)
				}
			}
			dir, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			entries, err := dir.Readdirnames(3)
			if err != nil && name != "original missing" {
				t.Fatal(err)
			}
			claim := r.Next
			expectedDigest := digest
			if name == "claim changed" {
				claim.BootID = "other-boot"
			}
			if name == "digest changed" {
				expectedDigest = fmt.Sprintf("%064x", 22)
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if name == "cancelled" {
				cancel()
			}
			reads := 0
			got, err := readLockedHostRenewalStatus(ctx, dir, claim, r, expectedDigest, canonical(r.Previous), entries, func(InitialHostCommission) (string, error) {
				reads++
				if name == "floor read fails" {
					return "", ErrHeld
				}
				if name == "floor changes" && reads == 2 {
					return digest, nil
				}
				return "", nil
			})
			if err == nil || got != (HostCommissionRenewalStatus{}) {
				t.Fatalf("unexpected approval: %+v %v", got, err)
			}
		})
	}
}

func putStatusFile(t *testing.T, path, name string, raw []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(path, name), raw, 0600); err != nil {
		t.Fatal(err)
	}
}

func statusFileSnapshot(t *testing.T, path string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(path)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		raw, err := os.ReadFile(filepath.Join(path, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[entry.Name()] = string(raw)
	}
	return out
}
