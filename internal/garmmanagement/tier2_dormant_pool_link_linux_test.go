//go:build linux

package garmmanagement

import (
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestTier2DormantLinkerPinsExactDisabledStageAndNoWriterCalls(t *testing.T) {
	ctx := t.Context()
	m, j, c, stock, _ := stageSetup(t)
	github, scope, writer, calls, _ := originFixture(t, j, c)
	scope.ForgeEndpoint = "disposable-forge"
	writer.scope = scope
	writer.created.ForgeEndpoint = scope.ForgeEndpoint
	writer.readback.ForgeEndpoint = scope.ForgeEndpoint
	if _, err := m.registerRepositoryOrigin(ctx, scope, github, writer); err != nil {
		t.Fatal(err)
	}
	stageScope := DisabledPoolStageScope{RequestID: requestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: scope.ForgeEndpoint}
	spec := nativeStageSpec()
	if _, err := m.CreateDisabledPool(ctx, stageScope.RequestID, stageScope.RepositoryID, stageExpected(t, c), spec, "prior disposable stage"); err != nil {
		t.Fatal(err)
	}
	reviewer, err := NewRepositoryPreactivationReviewer(m, scope.key(), stageScope, github)
	if err != nil {
		t.Fatal(err)
	}
	l := &Tier2DormantPoolLinker{reviewer: reviewer, provider: spec.ProviderName}
	gets, posts, creates, called := stock.gets, stock.posts, writer.creates, calls.Load()
	p, observed, err := l.ReviewStockObservation(ctx)
	if err != nil || observed.IsZero() || p.ProviderName != spec.ProviderName || p.PoolID != stageScope.PoolID ||
		p.RepositoryID != stageScope.RepositoryID || p.RegistrationID != scope.key() ||
		p.StageID != stageScope.RequestID || p.GitHubRepositoryID != scope.GitHubID ||
		p.GitHubOwnerID != scope.GitHubOwnerID || p.PoolFingerprint == "" || p.SpecFingerprint == "" {
		t.Fatalf("unbound review: %+v, %v", p, err)
	}
	if stock.gets-gets != 1 || calls.Load()-called != 2 || stock.posts != posts || writer.creates != creates {
		t.Fatal("review did not use the read-only exact bracketing path")
	}
	l.provider = "other-provider"
	if _, err := l.ReviewStockPins(ctx); !errors.Is(err, admission.ErrTier2LinkManual) {
		t.Fatalf("foreign provider did not fall back manually: %v", err)
	}
	l.provider = spec.ProviderName
	stock.observationEdit = func(row map[string]any) { row["enabled"] = true }
	if p, observed, err := l.ReviewStockObservation(ctx); !errors.Is(err, admission.ErrTier2LinkManual) || !observed.IsZero() || p != (admission.Tier2LinkStockPins{}) {
		t.Fatalf("enabled pool was represented as dormant: %v", err)
	}
	if stock.posts != posts || writer.creates != creates {
		t.Fatal("fallback performed a remote write")
	}
}
