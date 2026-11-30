package admission

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"time"
)

// SlotReuseHoldRecord is the durable, sanitized ledger record for one charged
// hold that the slot-reuse contract cares about. It carries no evidence, no
// credentials and no raw subject digests: only the reservation, whether its
// charged inventory row is linked, and the recorded incarnation lineage when
// reconciliation identified it. Classification is the consumer's job through
// ClassifySlotReuse; this type never supplies evidence facts.
type SlotReuseHoldRecord struct {
	Reservation         Reservation
	InventoryPresent    bool
	ResourceID          string
	RecordedIncarnation bool
	RecordedConflict    bool
	Instance            string
	Generation          string
	RecordedEpoch       int64
	ObservedAt          time.Time
}

// ReadSlotReuseHolds returns the durable slot-reuse record of every charged
// hold in one read transaction. Holds answered by an immutable release
// tombstone are no longer charged and are excluded. The result is ordered by
// request key so the view is deterministic. It never releases, retains or
// reclassifies anything.
func (s *SQLiteStore) ReadSlotReuseHolds(ctx context.Context) ([]SlotReuseHoldRecord, error) {
	var out []SlotReuseHoldRecord
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		released, err := sqliteReleasedKeys(tx)
		if err != nil {
			return err
		}
		rows, err := tx.Query(`SELECT r.request_key,r.pool,r.host,r.cpu,r.ram,r.disk,r.runners,r.state,r.created_at,
 COALESCE(i.resource_id,''),COALESCE(i.slot_subject,''),COALESCE(i.physical_pair,''),COALESCE(i.identity_epoch,0),
 COALESCE(i.incarnation_conflict,0),COALESCE(i.last_seen_at,'')
 FROM reservations r LEFT JOIN inventory i ON i.reservation_key=r.request_key ORDER BY r.request_key`)
		if err != nil {
			return err
		}
		defer rows.Close()
		out = []SlotReuseHoldRecord{}
		for rows.Next() {
			var record SlotReuseHoldRecord
			var pair, seenAt, created string
			var conflict int
			var slotSubject string
			if err := rows.Scan(&record.Reservation.Request.Key, &record.Reservation.Request.Pool, &record.Reservation.Request.Host,
				&record.Reservation.Request.Resources.CPU, &record.Reservation.Request.Resources.RAM, &record.Reservation.Request.Resources.Disk,
				&record.Reservation.Request.Resources.Runners, &record.Reservation.State, &created,
				&record.ResourceID, &slotSubject, &pair, &record.RecordedEpoch, &conflict, &seenAt); err != nil {
				return err
			}
			record.Reservation.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
			if err != nil || !validRequest(record.Reservation.Request) || !validState(record.Reservation.State) {
				return errors.New("invalid stored reservation")
			}
			if released[record.Reservation.Request.Key] {
				continue
			}
			if record.ResourceID != "" {
				record.InventoryPresent = true
			}
			record.RecordedIncarnation = slotSubject != ""
			switch conflict {
			case 0:
			case 1:
				record.RecordedConflict = true
			default:
				return errors.New("invalid stored incarnation conflict")
			}
			// The pair is the recorded original incarnation. Reconciliation keeps
			// it even after a conflicting subject permanently re-opaques the row,
			// so operators can see which incarnation the charge was bound to.
			if pair != "" {
				instance, generation, ok := strings.Cut(pair, "/")
				if !ok || instance == "" || generation == "" {
					return errors.New("invalid stored incarnation pair")
				}
				record.Instance, record.Generation = instance, generation
			}
			if seenAt != "" {
				record.ObservedAt, err = time.Parse(time.RFC3339Nano, seenAt)
				if err != nil {
					return errors.New("invalid stored incarnation observation")
				}
			}
			out = append(out, record)
		}
		return rows.Err()
	})
	return out, err
}
