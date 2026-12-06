package observerview

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurehold"
)

const PressureAdvisoryPath = Path + "/host-pressure-advisory"

type PressurePlacementView struct {
	Host     string `json:"host"`
	Reason   string `json:"reason"`
	Revision int64  `json:"hold_revision"`
}

type PressureAdvice struct {
	Host      string                     `json:"host"`
	Roster    string                     `json:"roster_sha256"`
	Epoch     uint64                     `json:"epoch"`
	State     pressurehold.PolicyStatus  `json:"state"`
	Placement PressurePlacementAuthority `json:"placement"`
}

type PressurePlacementAuthority struct {
	WriterLineage    string           `json:"writer_lineage"`
	WriterGeneration uint64           `json:"writer_generation"`
	DomainBinding    int64            `json:"domain_binding_revision"`
	PoolRevisions    map[string]int64 `json:"pool_revisions"`
}

type pressureAdvisory struct {
	live        context.Context
	policy      *pressurehold.InstalledPolicy
	identity    pressurehold.WindowIdentity
	recoveryKey [32]byte
	placement   PressurePlacementAuthority
}

func (h *Handler) SetPressureAdvisory(live context.Context, policy *pressurehold.InstalledPolicy, identity pressurehold.WindowIdentity, recovery [32]byte, placement PressurePlacementAuthority) {
	if live != nil && live.Done() != nil && policy != nil && identity.Epoch != 0 && identity.Host != "" && recovery != ([32]byte{}) {
		h.pressureAdvisory = &pressureAdvisory{live, policy, identity, recovery, placement}
	}
}

func (h *Handler) servePressureAdvisory(w http.ResponseWriter, r *http.Request) {
	a := h.pressureAdvisory
	if a == nil || !observerlease.Live(a.live) || r.Context().Err() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	ctx = observerlease.With(ctx, func() bool { return observerlease.Live(a.live) })
	detach := context.AfterFunc(a.live, cancel)
	defer func() { detach(); cancel() }()
	if r.Method == http.MethodPost {
		keys := r.Header.Values("X-Capacity-Pressure-Recovery")
		versions := r.Header.Values("If-Match")
		if len(keys) != 1 || len(versions) != 1 || r.ContentLength != 0 || r.Header.Get("Origin") != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		key, decodeErr := hex.DecodeString(keys[0])
		digest := sha256.Sum256(key)
		revision, parseErr := strconv.ParseInt(versions[0], 10, 64)
		if decodeErr != nil || len(key) != 32 || subtle.ConstantTimeCompare(digest[:], a.recoveryKey[:]) != 1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if parseErr != nil || strconv.FormatInt(revision, 10) != versions[0] ||
			a.policy.Recover(ctx, revision, hex.EncodeToString(digest[:]), time.Now()) != nil {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	status, err := a.policy.Status(ctx, time.Now())
	if err != nil || !observerlease.Live(a.live) || !observerlease.Live(ctx) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(PressureAdvice{Host: a.identity.Host, Roster: a.identity.BindingDigest, Epoch: a.identity.Epoch,
		State: status, Placement: a.placement})
}
