package pressurehold

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	maxWindowReceipts  = 8
	minWindowReceipts  = 3
	minWindowDuration  = time.Minute
	maxWindowGap       = 45 * time.Second
	maxLatestSampleAge = 30 * time.Second
	maxWindowDuration  = 5 * time.Minute

	// Full PSI avg10 in hundredths of a percentage point. These are fixed
	// advisory policy values, not deployment calibration or placement authority.
	pressureHigh = 1000
	pressureLow  = 100
	pressureMax  = 10000
)

type WindowBand uint8

const (
	WindowUnknown WindowBand = iota
	WindowSteady
	WindowSustainedHigh
	WindowSustainedLow
)

type WindowIdentity struct {
	Host, BootID, BindingDigest string
	Authority                   [32]byte
	Epoch                       uint64
}

// PressureReceipt is input already authenticated by the caller, not a proof
// minted by this package. ObservedAt is the trusted controller receipt time.
// EvidenceDigest identifies the exact, independently verified receipt bytes.
type PressureReceipt struct {
	Identity                     WindowIdentity
	ObservedAt                   time.Time
	EvidenceDigest               string
	MemoryFull, IOFull           uint16
	MemoryAvailable, IOAvailable bool // availability of the two PSI fields
}

type WindowDecision struct {
	band        WindowBand
	identity    WindowIdentity
	first, last time.Time
	evidence    string
}

func (d WindowDecision) Band() WindowBand { return d.band }

// EvaluatePressureWindow requires a caller-verified current identity, a
// chronological bounded window of authenticated receipts, and a trusted clock.
// Missing, mixed, duplicate, stale or discontinuous input stays unknown. Low
// is a recommendation only; it cannot clear an existing hold.
func EvaluatePressureWindow(current WindowIdentity, receipts []PressureReceipt, now time.Time) WindowDecision {
	if !hostID.MatchString(current.Host) || !hostID.MatchString(current.BootID) ||
		!digest.MatchString(current.BindingDigest) || current.Authority == ([32]byte{}) || current.Epoch == 0 ||
		len(receipts) < minWindowReceipts || len(receipts) > maxWindowReceipts || now.IsZero() {
		return WindowDecision{}
	}
	allHigh, allLow := true, true
	var prior time.Time
	exact := make([]PressureReceipt, 0, len(receipts))
	seen := make(map[string]bool, len(receipts))
	for _, r := range receipts {
		at := r.ObservedAt.UTC()
		if r.Identity != current || at.IsZero() || at.After(now) || !digest.MatchString(r.EvidenceDigest) ||
			seen[r.EvidenceDigest] || (!prior.IsZero() && (!at.After(prior) || at.Sub(prior) > maxWindowGap)) ||
			!r.MemoryAvailable || !r.IOAvailable || r.MemoryFull > pressureMax || r.IOFull > pressureMax {
			return WindowDecision{}
		}
		allHigh = allHigh && (r.MemoryFull >= pressureHigh || r.IOFull >= pressureHigh)
		allLow = allLow && r.MemoryFull <= pressureLow && r.IOFull <= pressureLow
		prior = at
		seen[r.EvidenceDigest] = true
		r.ObservedAt = at
		exact = append(exact, r)
	}
	first, last := exact[0].ObservedAt, prior
	if duration := last.Sub(first); duration < minWindowDuration || duration > maxWindowDuration || now.Sub(last) > maxLatestSampleAge {
		return WindowDecision{}
	}
	band := WindowSustainedHigh
	if allLow {
		band = WindowSustainedLow
	} else if !allHigh {
		band = WindowSteady
	}
	raw, err := json.Marshal(exact)
	if err != nil {
		return WindowDecision{}
	}
	prefix := "garm/advisory-sustained-pressure/v1\x00"
	if band != WindowSustainedHigh {
		prefix = "garm/advisory-pressure-observation/v1\x00"
	}
	hash := sha256.Sum256(append([]byte(prefix), raw...))
	return WindowDecision{band, current, first, last, hex.EncodeToString(hash[:])}
}

// LatchPressureWindow is advisory-only and applies the existing append CAS.
// The caller must keep the authenticated identity current across commit; this
// helper does not pin or refresh external enrollment authority. A fresh window
// must start after the previous transition, including an operator recovery.
func (s *Store) LatchPressureWindow(ctx context.Context, current WindowIdentity, expected int64, d WindowDecision, now time.Time) error {
	if s == nil || s.db == nil || ctx == nil || d.band != WindowSustainedHigh || d.identity != current ||
		d.last.After(now) || now.Sub(d.last) > maxLatestSampleAge {
		return ErrInvalid
	}
	return s.append(ctx, current.Host, expected, true, d.evidence, nil, now, d.first)
}

// RecoverPressureWindow consumes only a contiguous all-healthy window from
// the current authenticated identity. The whole window must follow the hold.
func (s *Store) RecoverPressureWindow(ctx context.Context, current WindowIdentity, expected int64, d WindowDecision, actor string, now time.Time) error {
	remaining := maxLatestSampleAge - now.Sub(d.last)
	if s == nil || ctx == nil || expected <= 0 || d.band != WindowSustainedLow || d.identity != current ||
		d.last.After(now) || remaining <= 0 || !digest.MatchString(actor) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, remaining)
	defer cancel()
	return s.append(ctx, current.Host, expected, false, d.evidence, actor, now, d.first)
}
