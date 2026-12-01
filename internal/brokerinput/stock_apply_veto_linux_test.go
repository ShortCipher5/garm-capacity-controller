package brokerinput

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestStockApplyVetoReasonFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want string
	}{
		{"admitted", nil, ""},
		{"pause", ErrStockApplyPaused, "operator_pause_active"},
		{"wrapped pause", fmt.Errorf("scope check: %w", ErrStockApplyPaused), "operator_pause_active"},
		{"unresolved operation", ErrStockApplyBlocked, "outcome_uncertain_pending_resolution"},
		{"journal unavailable", ErrStockApplyJournal, "outcome_uncertain_pending_resolution"},
		{"arbitrary read failure", errors.New("disk error"), "outcome_uncertain_pending_resolution"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := stockApplyVetoReason(tc.err); got != tc.want {
				t.Fatalf("stockApplyVetoReason(%v) = %q; want %q", tc.err, got, tc.want)
			}
		})
	}
}

func TestVetoStockMaximumPreviewWithholdsProposals(t *testing.T) {
	deadline := time.Now().Add(time.Minute).UTC()
	preview := &StockMaximumPreview{State: "proposed", HostEvidence: "configured_only", ExpiresAt: deadline, Proposals: []StockMaximumProposal{{PoolID: "p", RepositoryID: "r", Observed: 1, Suggested: 2}}}
	if got := vetoStockMaximumPreview(preview, ""); got != preview {
		t.Fatal("empty veto replaced an admitted preview")
	}
	if got := vetoStockMaximumPreview(nil, "operator_pause_active"); got != nil {
		t.Fatal("veto fabricated a missing preview")
	}
	vetoed := vetoStockMaximumPreview(preview, "operator_pause_active")
	if vetoed == preview || vetoed.State != "unavailable" || vetoed.Reason != "operator_pause_active" ||
		!vetoed.ExpiresAt.Equal(deadline) || vetoed.HostEvidence != "" ||
		vetoed.Proposals == nil || len(vetoed.Proposals) != 0 {
		t.Fatalf("vetoed preview = %+v", vetoed)
	}
	if preview.State != "proposed" || len(preview.Proposals) != 1 || preview.HostEvidence != "configured_only" {
		t.Fatal("veto mutated the admitted preview")
	}
}

func TestStockApplyGateControllerVerdicts(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	var gate StockApplyGate
	gate, _, _, _ = stockApplyTestController(t)
	scope := sha256.Sum256([]byte("reviewed scope"))
	if err := gate.AdmitScopeWork(ctx, scope, now); err != nil {
		t.Fatal("fresh scope vetoed", err)
	}
	controller := gate.(*StockApplyController)
	if err := controller.Pause(ctx, scope, "maintenance", now); err != nil {
		t.Fatal(err)
	}
	if err := gate.AdmitScopeWork(ctx, scope, now); !errors.Is(err, ErrStockApplyPaused) {
		t.Fatal("pause did not veto", err)
	}
	if reason := stockApplyVetoReason(gate.AdmitScopeWork(ctx, scope, now)); reason != "operator_pause_active" {
		t.Fatal("pause veto reason", reason)
	}
	if err := controller.Resume(ctx, scope, "maintenance done", now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if err := gate.AdmitScopeWork(ctx, scope, now.Add(2*time.Second)); err != nil {
		t.Fatal("resume kept veto", err)
	}
	plan, planNow := validatedStockApplyPlan(t, 1)
	if err := controller.RecordProposal(ctx, plan, 0, planNow); err != nil {
		t.Fatal(err)
	}
	planScope := plan.Scope
	if err := gate.AdmitScopeWork(ctx, planScope, planNow); !errors.Is(err, ErrStockApplyBlocked) {
		t.Fatal("unresolved proposal did not veto", err)
	}
	if reason := stockApplyVetoReason(gate.AdmitScopeWork(ctx, planScope, planNow)); reason != "outcome_uncertain_pending_resolution" {
		t.Fatal("blocked veto reason", reason)
	}
	// A pause recorded under another scope never blocks this scope's work.
	otherScope := sha256.Sum256([]byte("another reviewed scope"))
	if err := controller.Pause(ctx, otherScope, "maintenance", planNow); err != nil {
		t.Fatal(err)
	}
	if err := gate.AdmitScopeWork(ctx, planScope, planNow); !errors.Is(err, ErrStockApplyBlocked) {
		t.Fatal("foreign pause replaced the unresolved verdict", err)
	}
}

func TestPlanReaderStockApplyVetoConsultation(t *testing.T) {
	ctx := context.Background()
	now := time.Now().UTC()
	scope := [sha256.Size]byte{9}
	sample := scalingPreviewSample{scope: scope, StockScalingSample: StockScalingSample{source: "scoped", expires: now.Add(time.Minute)}}
	gate := &fixedStockApplyGate{err: ErrStockApplyJournal}
	p := &planReader{stockApplyGate: gate}
	if reason := p.stockApplyVeto(ctx, sample, nil, now); reason != "outcome_uncertain_pending_resolution" {
		t.Fatal("gate error did not veto", reason)
	}
	if gate.calls != 1 || gate.seen != scope {
		t.Fatalf("gate consulted with scope %x calls %d", gate.seen, gate.calls)
	}
	gate.err = nil
	if reason := p.stockApplyVeto(ctx, sample, nil, now); reason != "" {
		t.Fatal("admission vetoed", reason)
	}
	gate.err = ErrStockApplyPaused
	if reason := p.stockApplyVeto(ctx, sample, errors.New("sample failed"), now); reason != "" {
		t.Fatal("sample failure was reclassified", reason)
	}
	if reason := (&planReader{}).stockApplyVeto(ctx, sample, nil, now); reason != "" {
		t.Fatal("nil gate vetoed", reason)
	}
	p.stockApplyGate = gate
	if reason := p.stockApplyVeto(ctx, scalingPreviewSample{}, nil, now); reason != "" {
		t.Fatal("scopeless sample vetoed", reason)
	}
	// The advisory reader exposes the same gate to the loop without changing
	// the constructed reader's other wiring.
	wired := (&AdvisoryReader{reader: &planReader{}}).WithStockApplyGate(gate)
	if wired.reader.stockApplyGate != gate {
		t.Fatal("gate not attached to advisory reader")
	}
	if unchanged := (&AdvisoryReader{}).WithStockApplyGate(gate); unchanged == nil {
		t.Fatal("nil reader wrapper lost the receiver")
	}
}

type fixedStockApplyGate struct {
	err   error
	calls int
	seen  [sha256.Size]byte
}

func (g *fixedStockApplyGate) AdmitScopeWork(_ context.Context, scope [sha256.Size]byte, _ time.Time) error {
	g.calls++
	g.seen = scope
	return g.err
}
