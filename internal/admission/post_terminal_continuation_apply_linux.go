//go:build linux

package admission

import (
	"context"
	"database/sql"
	"reflect"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// PostTerminalContinuationPreflight only returns the immutable original plan
// after exact current native re-derivation. It never publishes a floor,
// invents host custody, creates a receipt or authorizes an apply.
type PostTerminalContinuationPreflight struct {
	Plan               DIRRenewalPlan `json:"plan"`
	PlanSHA256         string         `json:"plan_sha256"`
	CentralFloorSHA256 string         `json:"central_floor_sha256"`
}

func (s *SQLiteStore) PlanPostTerminalContinuation(ctx context.Context, req DIRRenewalRequest, original DIRRenewalPlan) (PostTerminalContinuationPreflight, error) {
	var out PostTerminalContinuationPreflight
	if s == nil || ctx == nil || req.Reboot != nil || req.PostTerminal == nil || req.PostTerminalHeldGateway == nil || s.writerAuthorityID != "" || original.PostTerminalHeldGateway == nil {
		return out, ErrRenewal
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		current, e := s.renewalPlan(tx, req)
		if e != nil || !SamePostTerminalContinuationPlan(original, current) {
			return ErrRenewal
		}
		if _, committed, e := readRenewal(tx); e != nil || committed {
			return ErrRenewal
		}
		anchor, e := renewalAnchor(original.Original.Spec.LineageID)
		if e != nil || anchor != "" && anchor != original.Digest() {
			return ErrRenewal
		}
		seal, e := renewalSeal(original.Original.Spec.LineageID)
		if e != nil || seal != "" {
			return ErrRenewal
		}
		out = PostTerminalContinuationPreflight{original, original.Digest(), anchor}
		return nil
	})
	if err != nil {
		return PostTerminalContinuationPreflight{}, err
	}
	return out, nil
}

func (s *SQLiteStore) ApplyPostTerminalContinuation(ctx context.Context, req DIRRenewalRequest, original DIRRenewalPlan, w DIRRenewalWitness, lanes []DormantBirthLaneEvidence, stock stockidentity.EmptyManagedInventory) error {
	if s == nil || ctx == nil || req.Reboot != nil || req.PostTerminal == nil || req.PostTerminalHeldGateway == nil ||
		!w.validPostTerminalContinuation(original, s.now().UTC()) ||
		!reflect.DeepEqual(*req.PostTerminalHeldGateway, w.PostTerminalContinuation.Review.FreshHeldGateway) {
		return ErrRenewal
	}
	return s.applyRenewalExact(ctx, req, w, lanes, stock, &original)
}
