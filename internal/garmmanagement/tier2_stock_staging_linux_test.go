//go:build linux

package garmmanagement

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestReviewedTier2StockStageReusesExactAckWithoutAnotherPost(t *testing.T) {
	for _, tc := range []string{"exact", "identity changes after review", "original POST unreadable", "enrollment revoked after reservation", "fingerprint changes during upstream reproof"} {
		t.Run(tc, func(t *testing.T) {
			ctx := t.Context()
			writer, j, client, f, path := stageSetup(t, false, true)
			f.templateID, f.stockRegistration, f.stockReadToken = 12, true, "private-stage-read-fixture"
			if tc == "original POST unreadable" {
				f.postStatus = 504
			}
			readClient, err := garmapi.NewManagement(garmapi.ManagementConfig{
				Endpoint: f.endpoint, Token: f.stockReadToken, Trust: f.trust,
				Providers: []string{"capacity"}, RepositoryIDs: []string{repoID},
			})
			if err != nil {
				t.Fatal(err)
			}
			defer readClient.Close()
			reader, err := New(readClient, j)
			if err != nil {
				t.Fatal(err)
			}
			github, origin, fixture, calls, drift := originFixtureAtAuthority(t, j, client, "github.com")
			spec := nativeStageSpec()
			spec.TemplateID = 12
			scope := Tier2StockStageScope{OriginRequestID: origin.key(), RepositoryID: repoID, ForgeEndpoint: origin.ForgeEndpoint, Spec: spec}
			s, err := NewReviewedTier2StockStager(reader, writer, github, scope)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := s.Review(ctx); !errors.Is(err, ErrTier2StockStageUnavailable) || f.posts != 0 || f.reads != 0 {
				t.Fatal("unacknowledged original was adopted", err)
			}
			if _, err := writer.registerRepositoryOrigin(ctx, origin, github, fixture); err != nil {
				t.Fatal(err)
			}
			if r, stage, err := s.PreactivationForReceipt(ctx); r != nil || stage != (DisabledPoolStageScope{}) || !errors.Is(err, ErrTier2StockStageUnavailable) {
				t.Fatalf("confirmed repository without stage produced a reviewer: %+v, %v", stage, err)
			}
			review, err := s.Review(ctx)
			if err != nil || review.Summary().RepositoryID != repoID || review.Summary().StageID == "" {
				t.Fatalf("review %+v %v", review.Summary(), err)
			}
			if tc == "identity changes after review" {
				drift.Store(calls.Load() + 1)
			}
			if tc == "enrollment revoked after reservation" {
				if _, err := s.StageWithEnrollmentGuard(ctx, review, nil); !errors.Is(err, ErrTier2StockStageUnavailable) {
					t.Fatalf("missing enrollment guard was accepted: %v", err)
				}
				beforeSourceChecks, guardCalls := calls.Load(), 0
				var stageReads, stockReads, sourceAtLastWriterRead, stockAtLastWriterRead atomic.Int32
				f.stockRepoRead = func(map[string]any) { stockReads.Add(1) }
				f.afterStageRepoRead = func() {
					if stageReads.Add(1) == 2 {
						sourceAtLastWriterRead.Store(calls.Load())
						stockAtLastWriterRead.Store(stockReads.Load())
					}
				}
				_, err := s.StageWithEnrollmentGuard(ctx, review, func(check context.Context) error {
					guardCalls++
					pending, err := j.Pending(check)
					if err != nil || len(pending) != 1 || pending[0].RequestID != review.Summary().StageID || f.posts != 0 {
						t.Fatalf("guard is not at the reserved before-POST boundary: %+v %v (%d posts)", pending, err, f.posts)
					}
					if stageReads.Load() != 2 || calls.Load() != beforeSourceChecks+2 ||
						calls.Load() != sourceAtLastWriterRead.Load() || stockReads.Load() == 0 ||
						stockReads.Load() != stockAtLastWriterRead.Load() {
						t.Fatalf("remote I/O was missing or ran after the final writer GET: writer=%d, source=%d/%d, stock=%d/%d",
							stageReads.Load(), calls.Load(), sourceAtLastWriterRead.Load(), stockReads.Load(), stockAtLastWriterRead.Load())
					}
					return errors.New("fixture enrollment was revoked during the final repository GET")
				})
				if !errors.Is(err, garmapi.ErrManagementNotDispatched) || f.posts != 0 || guardCalls != 1 {
					t.Fatal("failed enrollment guard did not prevent physical dispatch", err, f.posts, guardCalls)
				}
				if _, err := s.StageWithEnrollmentGuard(ctx, review, func(context.Context) error { t.Fatal("rejected review reused"); return nil }); !errors.Is(err, ErrRequestConflict) || f.posts != 0 {
					t.Fatal("rejected reservation reopened staging authority", err, f.posts)
				}
				return
			}
			if tc == "fingerprint changes during upstream reproof" {
				beforeSourceChecks := calls.Load()
				var writerReads atomic.Int32
				// Mount a read-side-only change in the shared stock fixture:
				// registration readback deliberately doesn't bind pool balancing,
				// but the writer's exact full repository fingerprint must.
				f.stockRepoRead = func(repo map[string]any) {
					if writerReads.Load() != 1 {
						t.Errorf("stock reproof outside initial writer/final writer bracket: %d", writerReads.Load())
					}
					f.stockRepoBalancer = "pack"
					repo["pool_balancing_type"] = f.stockRepoBalancer
				}
				f.afterStageRepoRead = func() { writerReads.Add(1) }
				_, err := s.StageWithEnrollmentGuard(ctx, review, func(context.Context) error {
					t.Error("local enrollment guard ran with a changed repository fingerprint")
					return nil
				})
				if !errors.Is(err, garmapi.ErrManagementConflict) || f.posts != 0 ||
					writerReads.Load() != 2 || calls.Load() != beforeSourceChecks+2 {
					t.Fatalf("full-fingerprint drift reached POST or bypassed final read: %v (posts=%d writer reads=%d source reads=%d)",
						err, f.posts, writerReads.Load(), calls.Load()-beforeSourceChecks)
				}
				if _, err := s.Stage(ctx, review); !errors.Is(err, ErrRequestConflict) || f.posts != 0 {
					t.Fatalf("rejected fingerprint opened retry authority: %v", err)
				}
				return
			}
			pool, err := s.Stage(ctx, review)
			switch tc {
			case "identity changes after review":
				if !errors.Is(err, garmapi.ErrManagementNotDispatched) || f.posts != 0 {
					t.Fatal("changed immutable github identity reached stage POST", err, f.posts)
				}
				return
			case "original POST unreadable":
				if !errors.Is(err, ErrOutcomeUnknown) || f.posts != 1 {
					t.Fatal("lost ack should remain unknown", err, f.posts)
				}
				if _, retryErr := s.Stage(ctx, review); !errors.Is(retryErr, ErrBlocked) || f.posts != 1 {
					t.Fatal("attempt replayed", retryErr)
				}
				if _, receiptErr := s.Receipt(ctx); !errors.Is(receiptErr, ErrTier2StockStageUnavailable) {
					t.Fatal("unproven original acknowledgement returned", receiptErr)
				}
				if r, stage, err := s.PreactivationForReceipt(ctx); r != nil || stage != (DisabledPoolStageScope{}) || !errors.Is(err, ErrTier2StockStageUnavailable) {
					t.Fatalf("unknown pool acknowledgement produced a reviewer: %+v, %v", stage, err)
				}
				return
			}
			if err != nil || pool.PoolID != poolID || !pool.DisabledReadback || pool.RouteInstalled || pool.ActivationAllowed || f.posts != 1 {
				t.Fatalf("pool %+v %v (%d posts)", pool, err, f.posts)
			}
			reopen, err := OpenJournal(path, j.Lineage())
			if err != nil {
				t.Fatal(err)
			}
			defer reopen.Close()
			writer, err = New(client, reopen)
			if err != nil {
				t.Fatal(err)
			}
			reader, err = New(readClient, reopen)
			if err != nil {
				t.Fatal(err)
			}
			restarted, err := NewReviewedTier2StockStager(reader, writer, github, scope)
			if err != nil {
				t.Fatal(err)
			}
			got, err := restarted.Receipt(ctx)
			if err != nil || got != pool || f.posts != 1 {
				t.Fatalf("restart receipt %+v %v (%d posts)", got, err, f.posts)
			}
			priorReads, priorGets, priorPosts, priorGitHub := f.reads, f.gets, f.posts, calls.Load()
			r, stage, err := restarted.PreactivationForReceipt(ctx)
			want := DisabledPoolStageScope{RequestID: pool.RequestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: origin.ForgeEndpoint}
			if err != nil || stage != want || r == nil || r.manager != reader || r.originRequestID != origin.key() || r.stage != want || r.github != github {
				t.Fatalf("restart reviewer escaped the exact original receipt or read-only identity: %+v, %v", stage, err)
			}
			if f.reads != priorReads || f.gets != priorGets || f.posts != priorPosts || calls.Load() != priorGitHub {
				t.Fatal("local reviewer construction performed upstream I/O")
			}
			if _, err := r.Review(ctx); err == nil {
				// The fixture pool advertises a different forge than the
				// acknowledged repository. Construction cannot qualify it.
				t.Fatal("a local receipt bypassed fresh forge verification")
			}
			if _, err := restarted.Review(ctx); !errors.Is(err, ErrTier2StockStageUnavailable) || f.posts != 1 {
				t.Fatalf("spent scope offered another staging review: %v (%d posts)", err, f.posts)
			}
		})
	}
}

func TestStockManualHandoffWiresVerifiedNativeRegistrationIntoDisabledStage(t *testing.T) {
	ctx := t.Context()
	writer, j, client, f, _ := stageSetup(t, false, true)
	f.templateID, f.stockRegistration, f.stockReadToken = 12, true, "private-handoff-read-fixture"
	f.stockRepoListCount = 2
	readClient, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: f.endpoint, Token: f.stockReadToken, Trust: f.trust,
		Providers: []string{"capacity"}, RepositoryIDs: []string{repoID}})
	if err != nil {
		t.Fatal(err)
	}
	defer readClient.Close()
	reader, err := New(readClient, j)
	if err != nil {
		t.Fatal(err)
	}
	github, origin, _, _, _ := originFixtureAtAuthority(t, j, client, "github.com")
	pin := StockRepositoryHandoffPin{Controller: origin.Controller, GitHubSource: origin.GitHubSource, GitHubOwnerID: origin.GitHubOwnerID,
		CredentialName: origin.CredentialName, CredentialID: origin.CredentialID, CredentialUpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	handoff, err := NewStockRepositoryHandoff(reader, github, demandobserver.RepositoryIdentityPin{GarmID: repoID, GitHubID: origin.GitHubID,
		Slug: origin.Owner + "/" + origin.Name}, origin.ForgeEndpoint, pin)
	if err != nil {
		t.Fatal(err)
	}
	spec := nativeStageSpec()
	spec.TemplateID = f.templateID
	stage, err := NewReviewedTier2StockStager(reader, writer, github, Tier2StockStageScope{OriginRequestID: handoff.LinkID(), RepositoryID: repoID,
		ForgeEndpoint: origin.ForgeEndpoint, Spec: spec, ManualHandoff: handoff})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handoff.Review(ctx); !errors.Is(err, ErrStockRepositoryHandoff) {
		t.Fatalf("ambiguous authenticated list was accepted: %v", err)
	}
	f.stockRepoListCount = 1
	if _, err := handoff.Review(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := stage.Review(ctx); !errors.Is(err, ErrTier2StockStageUnavailable) {
		t.Fatalf("read-only review conferred staging authority: %v", err)
	}
	view, err := handoff.Confirm(ctx)
	if err != nil || view.Status != "linked_verified_native_registration" || f.posts != 0 {
		t.Fatalf("manual link: %+v %v; posts %d", view, err, f.posts)
	}
	if _, err := handoff.Status(ctx); err != nil {
		t.Fatal(err)
	}
	review, err := stage.Review(ctx)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := stage.Stage(ctx, review)
	if err != nil || !pool.DisabledReadback || pool.ActivationAllowed || f.posts != 1 {
		t.Fatalf("stage: %+v, %v; posts %d", pool, err, f.posts)
	}
	// Local pool history cannot create an original registration acknowledgment.
	db, err := j.openOverviewRead()
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	if _, _, err := reader.readPreactivationPair(ctx, db, handoff.LinkID(), DisabledPoolStageScope{RequestID: pool.RequestID,
		RepositoryID: repoID, PoolID: pool.PoolID, ForgeEndpoint: origin.ForgeEndpoint}); err == nil {
		t.Fatal("manual link was accepted as an original create acknowledgment")
	}
	f.stockRepoListCount = 0
	if _, err := handoff.VerifyRemoval(ctx); !errors.Is(err, ErrStockRepositoryHandoff) {
		t.Fatalf("empty list substituted for exact removal readback: %v", err)
	}
	f.stockRepoAbsent = true
	if got, err := handoff.VerifyRemoval(ctx); err != nil || got.Status != "verified_native_removal" || f.posts != 1 {
		t.Fatalf("manual removal: %+v %v; posts %d", got, err, f.posts)
	}
	if _, err := handoff.Status(ctx); !errors.Is(err, ErrStockRepositoryHandoff) {
		t.Fatalf("removed registration remains linked: %v", err)
	}
}
