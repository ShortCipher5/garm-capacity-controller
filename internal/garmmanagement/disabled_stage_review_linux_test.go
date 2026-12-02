package garmmanagement

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

func TestDisabledPoolStageReviewReadOnlyExactScope(t *testing.T) {
	m, j, c, f, _ := stageSetup(t, false, true)
	ctx := t.Context()
	spec := nativeStageSpec()
	spec.TemplateID = 12
	f.templateID = spec.TemplateID
	scope := DisabledPoolStageScope{RequestID: requestID, RepositoryID: repoID, PoolID: poolID, ForgeEndpoint: "disposable-forge"}
	if _, err := m.ReviewDisabledPoolStage(ctx, scope); !errors.Is(err, ErrStagedPoolObservation) || f.gets != 0 {
		t.Fatal("unrecorded pool looked staged", err)
	}
	stage, err := m.CreateDisabledPool(ctx, requestID, repoID, stageExpected(t, c), spec, "fixture stage")
	if err != nil {
		t.Fatal(err)
	}
	beforeReview, err := j.Audit(ctx, 0, 100)
	if err != nil || len(beforeReview) != 4 || beforeReview[2].Kind != disabledPoolCreateValidatedPostEvent ||
		beforeReview[3].Kind != "confirmed" {
		t.Fatal("stock fixture failed to retain original POST and separate confirmation", err)
	}
	post, gets, reads := f.posts, f.gets, f.reads
	wrong := scope
	wrong.PoolID = nextID
	if _, err := m.ReviewDisabledPoolStage(ctx, wrong); !errors.Is(err, ErrStagedPoolObservation) || f.gets != gets {
		t.Fatal("mismatched scope reached the stock backend", err)
	}
	receipt, err := m.ReviewDisabledPoolStage(ctx, scope)
	if err != nil || !receipt.PoolDisabled || receipt.ActivationAllowed || receipt.ObservedAt.IsZero() ||
		receipt.RequestID != requestID || receipt.PoolID != poolID || receipt.RepositoryID != repoID || receipt.ProviderName != spec.ProviderName ||
		receipt.ForgeEndpoint != scope.ForgeEndpoint || receipt.Protocol != garmapi.StockDisabledPoolProtocol ||
		receipt.SpecFingerprint != stage.SpecFingerprint || receipt.PoolFingerprint != stage.PoolFingerprint ||
		f.posts != post || f.gets != gets+1 || f.reads != reads {
		t.Fatalf("not an exact, GET-only disabled stage review: %+v %v", receipt, err)
	}
	wrong = scope
	wrong.ForgeEndpoint = "another-forge"
	if _, err := m.ReviewDisabledPoolStage(ctx, wrong); !errors.Is(err, ErrStagedPoolObservation) {
		t.Fatal("unreviewed forge accepted", err)
	}
	f.observationEdit = func(row map[string]any) { row["enabled"] = true }
	if _, err := m.ReviewDisabledPoolStage(ctx, scope); !errors.Is(err, ErrStagedPoolObservation) || f.posts != post {
		t.Fatal("enabled pool became a disabled receipt or a write", err)
	}
	events, err := j.Audit(ctx, 0, 100)
	if err != nil || !reflect.DeepEqual(events, beforeReview) {
		t.Fatal("review appended journal rows or changed historical outcome", err)
	}
	wrong = scope
	wrong.RequestID = strings.Repeat("0", 36)
	if wrong.Valid() {
		t.Fatal("invalid request UUID")
	}
}
