package adminview

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// SlotReuseHoldDiagnostic is the sanitized read-only slot-reuse diagnosis for
// one charged hold. It exposes only hold identity fields already present in
// the ledger, the durable lineage flags reconciliation recorded, and the
// classifier's status name plus fixed reason code. It never carries
// credentials, raw evidence blobs, instance UUIDs or route/daemon/project
// fingerprints, and it grants nothing: the status is diagnostic, never
// permission to release.
type SlotReuseHoldDiagnostic struct {
	RequestKey                  string                     `json:"request_key"`
	Pool                        string                     `json:"pool"`
	Host                        string                     `json:"host"`
	Resources                   admission.Resources        `json:"resources"`
	State                       string                     `json:"state"`
	ChargedInventoryLinked      bool                       `json:"charged_inventory_linked"`
	RecordedIncarnation         bool                       `json:"recorded_incarnation"`
	RecordedIncarnationConflict bool                       `json:"recorded_incarnation_conflict"`
	SlotReuse                   admission.SlotReuseVerdict `json:"slot_reuse"`
}

// SlotReuseHoldsDiagnostics lists every charged hold once, ordered by request
// key, so an operator can see why each hold stays charged without presenting
// a credential, raw token or unsafe fallback.
type SlotReuseHoldsDiagnostics struct {
	ObservedAt time.Time                 `json:"observed_at"`
	Source     string                    `json:"source"`
	Holds      []SlotReuseHoldDiagnostic `json:"holds"`
}

// slotReuseHoldsDiagnostics presents exactly what the durable ledger records
// for each charged hold through the existing contract and classifier; it adds
// no classification of its own. The evidence-of-record uses the current
// contract version and the hold identity reconciliation durably recorded, and
// it deliberately attaches no qualified source class, so the verdict can never
// reach candidate_evidence_complete here. Only the guarded transition in
// admission consumes real evidence.
func slotReuseHoldsDiagnostics(records []admission.SlotReuseHoldRecord, now time.Time) SlotReuseHoldsDiagnostics {
	out := SlotReuseHoldsDiagnostics{Source: "charged-ledger", Holds: []SlotReuseHoldDiagnostic{}}
	for _, record := range records {
		evidence := admission.SlotReuseEvidence{
			Version: admission.SlotReuseEvidenceVersion,
			Identity: admission.SlotReuseIdentity{
				RequestKey: record.Reservation.Request.Key, Pool: record.Reservation.Request.Pool, Host: record.Reservation.Request.Host,
				CPU: record.Reservation.Request.Resources.CPU, RAM: record.Reservation.Request.Resources.RAM, Disk: record.Reservation.Request.Resources.Disk,
				ResourceID: record.ResourceID, Instance: record.Instance, Generation: record.Generation,
				Epoch: record.RecordedEpoch, ObservedAt: record.ObservedAt,
			},
		}
		out.Holds = append(out.Holds, SlotReuseHoldDiagnostic{
			RequestKey:                  record.Reservation.Request.Key,
			Pool:                        record.Reservation.Request.Pool,
			Host:                        record.Reservation.Request.Host,
			Resources:                   record.Reservation.Request.Resources,
			State:                       record.Reservation.State,
			ChargedInventoryLinked:      record.InventoryPresent,
			RecordedIncarnation:         record.RecordedIncarnation,
			RecordedIncarnationConflict: record.RecordedConflict,
			SlotReuse:                   admission.ClassifySlotReuse(record.Reservation.Request, evidence, now),
		})
	}
	out.ObservedAt = now.UTC()
	return out
}

// serveSlotReuseHolds is the disposable read-only operator view for charged
// holds: GET /admin/api/v1/slot-reuse-holds, read token only. It reports the
// slot-reuse classification reason per charged hold without ever storing,
// accepting or transmitting evidence, and it cannot release, retain or admit.
func (h *Handler) serveSlotReuseHolds(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if !adminAuthenticated(r, h.tokenHash) {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	records, err := h.store.ReadSlotReuseHolds(ctx)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	data, err := json.Marshal(slotReuseHoldsDiagnostics(records, time.Now().UTC()))
	if err != nil || len(data) > 2<<20 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_, _ = w.Write(append(data, '\n'))
}
