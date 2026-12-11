//go:build linux

package garmmanagement

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestStockStageLegacyRequestID(t *testing.T) {
	if got := stockStageID(strings.Repeat("a", 64), "11111111-1111-4111-8111-111111111111", ""); got != "88ba66d3-8e8c-8c1d-9631-9510415d4e62" {
		t.Fatalf("legacy stock stage key changed: %s", got)
	}
}

func TestStockStageDistinctOriginalsOnOneRepository(t *testing.T) {
	const siblingPool = "49111111-1111-4111-8111-111111111111"
	const siblingRecipe = "72111111-1111-4111-8111-111111111111"
	const alternateRecipe = "86111111-1111-4111-8111-111111111111"
	for _, outcome := range []string{"confirmed", "unknown", "duplicate native UUID", "invalid POST with UUID", "validated POST failed GET"} {
		t.Run(outcome, func(t *testing.T) {
			ctx := t.Context()
			writer, j, nativeWriter, f, path := stageSetup(t, false, true)
			f.templateID, f.stockRegistration, f.stockReadToken, f.stockRepoListCount = 12, true, "stock-stage-reader", 1
			f.returnedPoolIDs = []string{poolID, siblingPool}
			if outcome == "duplicate native UUID" {
				f.returnedPoolIDs[1] = poolID
			}
			nativeReader, err := garmapi.NewManagement(garmapi.ManagementConfig{Endpoint: f.endpoint, Token: f.stockReadToken, Trust: f.trust,
				Providers: []string{"capacity"}, RepositoryIDs: []string{repoID}})
			if err != nil {
				t.Fatal(err)
			}
			defer nativeReader.Close()
			reader, err := New(nativeReader, j)
			if err != nil {
				t.Fatal(err)
			}
			github, origin, _, _, _ := originFixtureAtAuthority(t, j, nativeWriter, "github.com")
			makeHandoff := func(reader *Manager) *StockRepositoryHandoff {
				t.Helper()
				h, err := NewStockRepositoryHandoff(reader, github, demandobserver.RepositoryIdentityPin{GarmID: repoID, GitHubID: origin.GitHubID, Slug: origin.Owner + "/" + origin.Name},
					origin.ForgeEndpoint, StockRepositoryHandoffPin{Controller: origin.Controller, GitHubSource: origin.GitHubSource, GitHubOwnerID: origin.GitHubOwnerID,
						CredentialName: origin.CredentialName, CredentialID: origin.CredentialID, CredentialUpdatedAt: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
				if err != nil {
					t.Fatal(err)
				}
				return h
			}
			handoff := makeHandoff(reader)
			if _, err := handoff.Confirm(ctx); err != nil {
				t.Fatal(err)
			}
			spec := nativeStageSpec()
			spec.TemplateID = f.templateID
			stager := func(recipe, host string) *ReviewedTier2StockStager {
				t.Helper()
				s, err := NewReviewedTier2StockStager(reader, writer, github, Tier2StockStageScope{ManualHandoff: handoff, OriginRequestID: handoff.LinkID(),
					RepositoryID: repoID, ForgeEndpoint: origin.ForgeEndpoint, PoolRecipeID: recipe, HostID: host, Spec: spec})
				if err != nil {
					t.Fatal(err)
				}
				return s
			}
			f.observationEdit = func(row map[string]any) { row["endpoint"] = map[string]any{"name": origin.ForgeEndpoint} }
			primary, sibling := stager("", ""), stager(siblingRecipe, "host-b")
			stage := func(s *ReviewedTier2StockStager) (StagedPool, error) {
				t.Helper()
				review, err := s.Review(ctx)
				if err != nil {
					t.Fatal(err)
				}
				return s.StageWithEnrollmentGuard(ctx, review, func(context.Context) error { return nil })
			}
			first, err := stage(primary)
			if err != nil || first.PoolID != poolID {
				t.Fatalf("primary %+v %v", first, err)
			}
			if outcome == "unknown" {
				f.postStatus = 504
			}
			if outcome == "validated POST failed GET" {
				f.getStatus = 503
			}
			if outcome == "invalid POST with UUID" {
				f.badPost = true
			}
			second, err := stage(sibling)
			if outcome == "confirmed" {
				if err != nil || second.PoolID != siblingPool || second.RequestID == first.RequestID || f.posts != 2 {
					t.Fatalf("wrong native sibling %+v %v", second, err)
				}
			} else if !errors.Is(err, ErrOutcomeUnknown) || f.posts != 2 {
				t.Fatalf("uncertain POST result escaped original hold: %+v %v", second, err)
			}

			reopened, err := OpenJournal(path, j.Lineage())
			if err != nil {
				t.Fatal(err)
			}
			defer reopened.Close()
			writer, err = New(nativeWriter, reopened)
			if err != nil {
				t.Fatal(err)
			}
			reader, err = New(nativeReader, reopened)
			if err != nil {
				t.Fatal(err)
			}
			handoff = makeHandoff(reader)
			primary, sibling = stager("", ""), stager(siblingRecipe, "host-b")
			if _, err := sibling.Review(ctx); err == nil || f.posts != 2 {
				t.Fatal("restarted stage offered a second POST")
			}
			if outcome != "confirmed" {
				if _, err := sibling.Receipt(ctx); err == nil {
					t.Fatal("incomplete or duplicate native acknowledgement became confirmed")
				}
				pending, err := reopened.Pending(ctx)
				if err != nil || len(pending) != 1 || pending[0].RequestID != sibling.stageID {
					t.Fatalf("lost original unknown %v %v", pending, err)
				}
				before, err := reopened.Audit(ctx, 0, 100)
				if err != nil {
					t.Fatal(err)
				}
				f.getStatus = 0
				proof, err := sibling.ObserveUnconfirmed(ctx)
				if outcome == "validated POST failed GET" {
					if err != nil || proof.PoolID != siblingPool || proof.RequestID != sibling.stageID || proof.RepositoryID != repoID || proof.ObservedAt.IsZero() || f.poolGets[len(f.poolGets)-1] != siblingPool {
						t.Fatalf("original read-only native UUID readback %+v %v", proof, err)
					}
					for _, other := range []*ReviewedTier2StockStager{primary, stager(alternateRecipe, "host-b"), stager(siblingRecipe, "host-c")} {
						if _, err := other.ObserveUnconfirmed(ctx); err == nil {
							t.Fatal("another host, stage or recipe inherited the held acknowledgement")
						}
					}
					f.observationEdit = func(row map[string]any) {
						row["enabled"] = true
						row["endpoint"] = map[string]any{"name": origin.ForgeEndpoint}
					}
					if _, err := sibling.ObserveUnconfirmed(ctx); err == nil {
						t.Fatal("changed native pool returned as expected disabled stage")
					}
				} else if err == nil {
					t.Fatalf("missing, invalid or duplicate original ACK accepted %+v", proof)
				}
				after, err := reopened.Audit(ctx, 0, 100)
				still, pendingErr := reopened.Pending(ctx)
				if err != nil || pendingErr != nil || !reflect.DeepEqual(before, after) || !reflect.DeepEqual(still, pending) || f.posts != 2 {
					t.Fatal("native readback changed a journal hold or submitted another POST", err, pendingErr)
				}
				if _, err := sibling.Receipt(ctx); err == nil {
					t.Fatal("current state turned an unknown stage into a receipt")
				}
				if _, err := sibling.ReviewVerifiedPolicyLink(ctx); err == nil {
					t.Fatal("unknown stage yielded an actionable policy link")
				}
				return
			}
			for _, row := range []struct {
				s        *ReviewedTier2StockStager
				original StagedPool
			}{{primary, first}, {sibling, second}} {
				got, err := row.s.Receipt(ctx)
				if err != nil || got != row.original {
					t.Fatalf("wrong durable native receipt %+v %v", got, err)
				}
				link, err := row.s.ReviewVerifiedPolicyLink(ctx)
				if err != nil || link.Route.StockRouteScope != row.s.PoolRecipeID() || link.PoolID != got.PoolID || link.Route.Stock.StageID != got.RequestID || f.poolGets[len(f.poolGets)-1] != got.PoolID {
					t.Fatalf("wrong live native readback %+v %v", link, err)
				}
			}
			for _, changed := range []*ReviewedTier2StockStager{stager(alternateRecipe, "host-b"), stager(siblingRecipe, "host-c")} {
				if _, err := changed.Receipt(ctx); err == nil {
					t.Fatal("changed recipe inherited a native receipt")
				}
				if _, err := changed.Review(ctx); err == nil {
					t.Fatal("moving a spent host or recipe created a fresh POST opportunity")
				}
			}
			f.observationEdit = func(row map[string]any) {
				row["id"] = first.PoolID
				row["endpoint"] = map[string]any{"name": origin.ForgeEndpoint}
			}
			if _, err := sibling.ReviewVerifiedPolicyLink(ctx); err == nil || f.posts != 2 {
				t.Fatal("readback for a different original pool was accepted")
			}
		})
	}
}
