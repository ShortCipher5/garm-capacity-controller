package brokerinput

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"
)

// StockApplyGate is the durable, read-only admission verdict consulted by the
// advisory loop before it proposes new controller-initiated stock settings
// work for a reviewed scope. *StockApplyController satisfies it. A nil verdict
// admits the proposal; every non-nil error vetoes it, so a missing journal or
// an error reading it blocks new work rather than allowing it.
type StockApplyGate interface {
	AdmitScopeWork(ctx context.Context, scope [sha256.Size]byte, now time.Time) error
}

// stockApplyVetoReason maps the durable admission verdict to the existing
// operator-visible reason codes. Fail closed: only an explicit nil verdict
// admits new proposals; a pause, an unresolved operation or an unreadable
// journal all veto, and every veto that is not a pause reports the unresolved
// outcome code because the durable state cannot be proven safe to build on.
func stockApplyVetoReason(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, ErrStockApplyPaused) {
		return stockApplyReasonPauseActive
	}
	return stockApplyReasonOutcomeUncertain
}

// vetoStockMaximumPreview replaces one proposal preview when the durable
// stock-apply verdict vetoes new controller-initiated work. The section stays
// on the wire with its own deadline, but withholds every proposal and its
// host evidence, exactly like any other unavailable preview.
func vetoStockMaximumPreview(preview *StockMaximumPreview, reason string) *StockMaximumPreview {
	if reason == "" || preview == nil {
		return preview
	}
	return &StockMaximumPreview{State: "unavailable", Reason: reason, ExpiresAt: preview.ExpiresAt, Proposals: []StockMaximumProposal{}}
}
