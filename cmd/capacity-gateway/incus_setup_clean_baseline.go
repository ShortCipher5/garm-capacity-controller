package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// This file and its exact hash are deployment-owned. The UI only selects a
// configured target; it cannot supply a profile, receipt, or any of its pins.
type incusSetupCleanBaselineSource struct {
	File   string `json:"file"`
	SHA256 string `json:"sha256"`
}

func (s incusSetupCleanBaselineSource) load(now time.Time) (incussetup.CleanBaseline, error) {
	var none incussetup.CleanBaseline
	if len(s.File) > 4096 || !filepath.IsAbs(s.File) || filepath.Clean(s.File) != s.File ||
		len(s.SHA256) != sha256.Size*2 || strings.ToLower(s.SHA256) != s.SHA256 {
		return none, adminview.ErrConfiguration
	}
	raw, err := securefiles.Read(s.File, 8192)
	if err != nil {
		return none, adminview.ErrConfiguration
	}
	h := sha256.Sum256(raw)
	if hex.EncodeToString(h[:]) != s.SHA256 {
		return none, adminview.ErrConfiguration
	}
	var baseline incussetup.CleanBaseline
	var compact bytes.Buffer
	if json.Compact(&compact, raw) != nil || json.Unmarshal(raw, &baseline) != nil || !baseline.Valid(now) {
		return none, adminview.ErrConfiguration
	}
	// Explicit canonical fields and order reject duplicates, extra fields,
	// alternate encodings, and case-insensitive aliases.
	canonical, err := json.Marshal(baseline)
	if err != nil || !bytes.Equal(compact.Bytes(), canonical) {
		return none, adminview.ErrConfiguration
	}
	return baseline, nil
}

// A passing check is authority at this cutoff, not a cancellation receipt
// for any remote effect already dispatched. Uncertain outcomes stay held.
func (s incusSetupCleanBaselineSource) authorized(ctx context.Context) bool {
	if ctx.Err() != nil {
		return false
	}
	_, err := s.load(time.Now())
	return err == nil && ctx.Err() == nil
}
