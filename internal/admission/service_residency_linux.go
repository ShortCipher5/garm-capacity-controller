package admission

import (
	"cmp"
	"database/sql"
	"encoding/json"
	"slices"
	"time"
)

// Residency is measured in slot milliseconds. Protected is a subset of
// Owned. Borrowing stays charged through retirement, even past lease expiry.
type Residency struct {
	Repository                           string
	From, Through                        time.Time
	Owned, Borrowed, Unattributed, Total int64
	Protected, ProtectionUnknown         int64
}

type originalUsage struct {
	repo         string
	loanFrom     int64
	protectedCap int64 // -1 means the historical policy cannot be established
}

// Read immutable original intervals in the same read view as chargeback.
// A metering baseline can include pre-existing allocations. Do not infer
// their admission owner from the repository assigned at meter installation.
func originalUsageByCharge(tx *sql.Tx, costs []costPeriod) (map[string]originalUsage, error) {
	policy, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return nil, err
	}
	var changed int64
	if err := tx.QueryRow("SELECT coalesce(max(sequence),0) FROM audit WHERE kind='advisory_broker_policy_replaced'").Scan(&changed); err != nil {
		return nil, err
	}
	requested := map[string]bool{}
	for _, c := range costs {
		requested[c.ID] = true
	}
	rows, err := tx.Query(`SELECT c.charge,c.starts,c.seq,c.detail,c.digest,a.kind
		FROM cost_intervals c JOIN audit a ON a.sequence=c.seq
		WHERE c.id IN (SELECT min(id) FROM cost_intervals GROUP BY charge)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]originalUsage{}
	for rows.Next() {
		var id, digest, kind string
		var start, seq int64
		var raw []byte
		if err := rows.Scan(&id, &start, &seq, &raw, &digest, &kind); err != nil {
			return nil, err
		}
		if !requested[id] {
			continue
		}
		var x billingPart
		if json.Unmarshal(raw, &x) != nil || fleetHash([]any{id, start, x}) != digest {
			return nil, ErrDenied
		}
		u := originalUsage{repo: x.Repo, protectedCap: -1}
		if kind == "slot_budget" || kind == "reconciliation_completed" {
			u.repo = ""
		}
		if s := policy.Sharing; s != nil && seq > changed && s.Host == x.Host && s.Group == x.Group {
			if share, ok := s.Shares[u.repo]; ok {
				u.protectedCap = share.Protected
			}
		}
		out[id] = u
	}
	if err := rows.Err(); err != nil || len(out) != len(requested) {
		return nil, ErrDenied
	}
	ok, err := loanCatalog(tx)
	if err != nil || !ok {
		return out, err
	}
	// The management preview retains a bounded recent sample. Historical
	// billing needs all loans for the selected charges, including returned ones.
	loans, err := tx.Query(`SELECT r.request_key,l.borrower,l.started,a.kind,a.request_key,l.lane
		FROM lane_loans l JOIN guarded_dir_lane_reservations r ON r.lane_id=l.lane
		JOIN audit a ON a.sequence=l.seq`)
	if err != nil {
		return nil, err
	}
	defer loans.Close()
	for loans.Next() {
		var key, borrower, kind, auditID, lane string
		var started int64
		if loans.Scan(&key, &borrower, &started, &kind, &auditID, &lane) != nil || kind != "share_loan" || auditID != lane || started <= 0 || started > 9e12 {
			return nil, ErrDenied
		}
		id := chargeReference("request", key)
		u, exists := out[id]
		if !exists {
			continue
		}
		if u.loanFrom != 0 || u.repo != "" && u.repo != borrower {
			return nil, ErrDenied
		}
		u.loanFrom = started * 1000
		out[id] = u
	}
	return out, loans.Err()
}

type usageChange struct {
	at, delta int64
}

func residencyByPeriod(costs []costPeriod, owners map[string]originalUsage, scope string, from, through time.Time) ([]Residency, error) {
	type key struct {
		team string
		week int64
	}
	byPeriod := map[key]*Residency{}
	changes := map[key][]usageChange{}
	limits := map[key]int64{}
	const week = int64(7 * 24 * time.Hour / time.Millisecond)
	var total int64
	for _, x := range costs {
		u, ok := owners[x.ID]
		if !ok {
			return nil, ErrDenied
		}
		if scope != "" && (u.repo == "" || scope != "repository/"+u.repo) {
			continue
		}
		left, right := max(x.From, from.UnixMilli()), through.UnixMilli()
		if x.End != 0 {
			right = min(right, x.End)
		}
		for left < right {
			start := left - (left-from.UnixMilli())%week
			end := min(start+week, through.UnixMilli())
			k := key{u.repo, start}
			if byPeriod[k] == nil {
				byPeriod[k] = &Residency{Repository: u.repo, From: time.UnixMilli(start).UTC(), Through: time.UnixMilli(end).UTC()}
			}
			r := byPeriod[k]
			next := min(end, right)
			if left < u.loanFrom {
				next = min(next, u.loanFrom)
			}
			n, err := slotsMillis(next-left, x.Slots)
			if err != nil || total > 9e15-n {
				return nil, ErrDenied
			}
			total += n
			r.Total += n
			switch {
			case u.repo == "":
				r.Unattributed += n
			case u.loanFrom > 0 && left >= u.loanFrom:
				r.Borrowed += n
			default:
				r.Owned += n
				if u.protectedCap < 0 {
					r.ProtectionUnknown += n
				} else {
					limits[k] = u.protectedCap
					changes[k] = append(changes[k], usageChange{left, x.Slots}, usageChange{next, -x.Slots})
				}
			}
			left = next
		}
	}
	var result []Residency
	for k, r := range byPeriod {
		// Protected capacity is a floor for the team, never per runner.
		events := changes[k]
		slices.SortFunc(events, func(a, b usageChange) int { return cmp.Compare(a.at, b.at) })
		var active, last int64
		for _, event := range events {
			r.Protected += min(limits[k], active) * (event.at - last)
			active += event.delta
			last = event.at
		}
		if active != 0 || r.Owned+r.Borrowed+r.Unattributed != r.Total {
			return nil, ErrDenied
		}
		result = append(result, *r)
	}
	slices.SortFunc(result, func(a, b Residency) int {
		if n := a.From.Compare(b.From); n != 0 {
			return n
		}
		return cmp.Compare(a.Repository, b.Repository)
	})
	return result, nil
}
