//go:build linux

package nativecapsule

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeegress"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

func TestExecutionBoundaryPreviewRejectsAbsentTypedRuntime(t *testing.T) {
	for _, r := range []*Running{nil, {}, {staged: &Staged{}}} {
		if err := r.verifyExecutionBoundaryPreview(context.Background(), nativeegress.Birth{}, strings.Repeat("b", 64)); err != ErrCapsule {
			t.Fatal("missing runtime or independent egress accepted")
		}
	}
}

func TestExecutionBoundaryPreviewIdentityPrefilterRejectsReplacement(t *testing.T) {
	id := strings.Repeat("a", 64)
	held := nativeegress.Record{BirthID: id, Namespace: 42, PolicyDigest: strings.Repeat("b", 64)}
	storage := nativezfs.Record{CapsuleID: id, UserNamespace: 9, Dataset: "fixture/child", RootGUID: "1", GUID: "2", RuntimeGUID: "3", PoolGUID: "4", QuotaBytes: 4096}
	if !previewBoundaryIdentityMatches(id, id, storage, held, held) {
		t.Fatal("pure matching prefilter denied equal values")
	}
	for _, change := range []func(*nativezfs.Record, *nativeegress.Record){
		func(s *nativezfs.Record, _ *nativeegress.Record) { s.CapsuleID = strings.Repeat("c", 64) },
		func(s *nativezfs.Record, _ *nativeegress.Record) { s.RuntimeGUID = "" },
		func(s *nativezfs.Record, _ *nativeegress.Record) { s.QuotaBytes = 0 },
		func(_ *nativezfs.Record, e *nativeegress.Record) { e.Namespace++ },
		func(_ *nativezfs.Record, e *nativeegress.Record) { e.PolicyDigest = strings.Repeat("d", 64) },
	} {
		s, e := storage, held
		change(&s, &e)
		if previewBoundaryIdentityMatches(id, id, s, held, e) {
			t.Fatal("missing/replaced sealed scope passed pure prefilter")
		}
	}
	if previewBoundaryIdentityMatches(id, strings.Repeat("c", 64), storage, held, held) {
		t.Fatal("different peer birth passed pure prefilter")
	}
}

func TestExecutionBoundaryPreviewStopsOnFirstFailedOrCanceledReadback(t *testing.T) {
	for _, failAt := range []int{-1, 0, 1, 2, 3} {
		ctx, cancel := context.WithCancel(context.Background())
		var got []int
		check := func(i int) func(context.Context) error {
			return func(context.Context) error {
				got = append(got, i)
				if i == failAt {
					cancel()
				}
				return nil
			}
		}
		err := runExecutionBoundaryPreviewChecks(ctx, check(0), check(1), check(2), check(3))
		cancel()
		want := []int{0, 1, 2, 3}
		if failAt >= 0 {
			want = want[:failAt+1]
		}
		if !reflect.DeepEqual(got, want) || (err == nil) != (failAt < 0) {
			t.Fatalf("readback sequence %v vs %v, err=%v", got, want, err)
		}
	}
}

func TestExecutionBoundaryPreviewNeverContinuesAfterRefusedSeal(t *testing.T) {
	scope := func(context.Context) error { return nil }
	seal := func(context.Context) error { return ErrCapsule }
	later := func(context.Context) error {
		t.Fatal("continued without a committed sealed budget")
		return nil
	}
	if err := runExecutionBoundaryPreviewChecks(context.Background(), scope, seal, later, later); err != ErrCapsule {
		t.Fatal("failed seal accepted", err)
	}
}
