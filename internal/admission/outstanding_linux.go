package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

const OutstandingPageSize = 25

var ErrOutstandingChanged = errors.New("charged snapshot changed")
var ErrOutstandingQuery = errors.New("invalid outstanding query")
var outstandingFilter = regexp.MustCompile(`^[A-Za-z0-9_.:-]{0,128}$`)

type OutstandingQuery struct {
	Identity, Host, State, Sort, Revision string
	Offset                                int
}
type OutstandingCharge struct {
	Kind      string                `json:"kind"`
	ID        string                `json:"id"`
	Host      string                `json:"host"`
	Pool      string                `json:"pool,omitempty"`
	Size      Resources             `json:"resources"`
	State     string                `json:"state"`
	Since     time.Time             `json:"since,omitzero"`
	Stage     string                `json:"stage"`
	Condition string                `json:"condition"`
	Owner     string                `json:"owner"`
	Evidence  string                `json:"evidence"`
	Lane      *FleetLaneObservation `json:"lane,omitempty"`
	LaneID    string                `json:"lane_id,omitempty"`
	Request   string                `json:"request,omitempty"`
	Grant     string                `json:"grant,omitempty"`
}
type ReconciliationRecord struct {
	Sequence string    `json:"sequence"`
	Kind     string    `json:"kind"`
	At       time.Time `json:"at"`
}
type OutstandingView struct {
	ObservedAt     time.Time              `json:"observed_at"`
	Ready          bool                   `json:"ready"`
	Revision       string                 `json:"revision"`
	Offset         int                    `json:"offset"`
	Matches        int                    `json:"matches"`
	Unknown        int                    `json:"unknown"`
	MissingAge     int                    `json:"missing_age"`
	UnmatchedLanes int                    `json:"unmatched_lanes"`
	Total          Resources              `json:"total"`
	Rows           []OutstandingCharge    `json:"rows"`
	Recent         []ReconciliationRecord `json:"recent"`
}

func chargeReference(kind, key string) string {
	if kind != "inventory" && nonZeroDigest(key) {
		return key
	}
	return evidenceDigest([]byte("charge/v1\x00" + kind + "\x00" + key))
}

func (c *OutstandingCharge) explain() {
	c.Owner, c.Evidence = "Writer operator", "Verify the original owner and reconcile a complete fenced inventory."
	switch {
	case c.Condition == "conflict" || c.Stage == "conflict":
		c.Condition = "conflict"
		c.Evidence = "Resolve conflicting identity or state records against the original journal."
	case c.Kind == "inventory" || c.State == "orphan":
		c.Condition = "ownership"
	case c.State == "withdrawing" && c.Stage == "unavailable":
		c.Condition, c.Owner, c.Evidence = "missing", "Host custodian", "Resolve unconfirmed preparation before withdrawal."
	case c.Stage == "completed" || c.State == "deleting" || c.State == "withdrawing":
		c.Condition, c.Owner, c.Evidence = "retiring", "Host custodian", "Verify drain, registration removal, native retirement and storage absence."
	case c.State == "failed" || c.Stage == "unavailable" || c.Stage == "" || c.Stage == "expired" || c.State == "unknown" && c.Stage != "started":
		c.Condition = "missing"
	case c.Stage == "started":
		c.Condition, c.Owner, c.Evidence = "missing", "Job observer", "Match the original runner to a verified job attempt."
	case c.State == "reserved" || c.State == "granted" || c.State == "creating" || c.State == "preparing":
		c.Condition, c.Owner, c.Evidence = "provisioning", "Provisioner", "Check the original grant, create receipt and registration before retrying."
	case c.State == "idle":
		c.Condition, c.Owner, c.Evidence = "active", "Runner operator", "Drain this registration and check for late assignments."
	case c.State == "overhead":
		c.Condition, c.Owner, c.Evidence = "accounted", "Host custodian", "Verify the current bound storage or domain ceiling."
	default:
		c.Condition, c.Owner, c.Evidence = "active", "Job observer", "Observe completion and drain before requesting retirement."
		if c.State == "prepared" {
			c.Owner, c.Evidence = "Provisioner", "Confirm transfer or obtain an authenticated withdrawal receipt."
		}
	}
	if c.Stage == "" {
		c.Stage = "unavailable"
	}
}

func supplementalCharges(tx *sql.Tx) ([]OutstandingCharge, error) {
	var rows []OutstandingCharge
	domains, err := sqliteNativeDomainOverheads(tx)
	if err != nil {
		return nil, err
	}
	for _, d := range domains {
		rows = append(rows, OutstandingCharge{Kind: "domain", ID: chargeReference("domain", d.DomainID), Host: d.Host, Size: d.Resources, State: "overhead", Stage: "recorded", Since: d.RecordedAt})
	}
	artifacts, err := sqliteNativeArtifactOverheads(tx)
	if err != nil {
		return nil, err
	}
	for _, a := range artifacts {
		rows = append(rows, OutstandingCharge{Kind: "artifact", ID: chargeReference("artifact", artifactRootKey(a)), Host: a.Host, Size: a.Resources, State: "overhead", Stage: "recorded", Since: a.RecordedAt})
	}
	preps, err := readDirPreparations(tx)
	if err != nil {
		return nil, err
	}
	for _, p := range preps {
		c := OutstandingCharge{Kind: "preparation", ID: p.ID, Host: p.Host, Pool: p.Pool, Size: p.Size, State: p.State, Stage: p.State, Request: chargeReference("request", p.RequestKey)}
		var at string
		if err := tx.QueryRow("SELECT recorded_at FROM audit WHERE kind='dir_preparation_preparing' AND request_key=? ORDER BY sequence LIMIT 1", p.ID).Scan(&at); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
		c.Since, _ = time.Parse(time.RFC3339Nano, at)
		if p.CancelUnconfirmed {
			c.Stage = "unavailable"
		}
		rows = append(rows, c)
	}
	return rows, nil
}

// Reserved lanes own a charge. Consumed lanes supply provenance for the
// existing grant or stock reservation, never another debit.
func joinOutstandingLanes(tx *sql.Tx, rows map[string]*OutstandingCharge) (int, error) {
	work, err := readLanePlanningWork(tx)
	if err != nil {
		return 0, err
	}
	missing := 0
	for _, w := range work {
		r, err := scanDirLaneReservation(tx.QueryRow("SELECT "+dirLaneReservationCols+" FROM guarded_dir_lane_reservations WHERE request_key=?", w.requestKey))
		if err != nil || !r.Valid() {
			return 0, ErrGuardedDirLifecycle
		}
		lane := FleetLaneObservation{Host: w.Host, Pool: w.Pool, RequestKey: w.requestKey, State: r.State, RepositoryID: strconv.FormatInt(r.RepositoryNumericID, 10), JobID: strconv.FormatInt(w.WorkflowJobID, 10), WorkflowID: strconv.FormatInt(r.WorkflowDefinitionID, 10)}
		observeLaneProgress(tx, &lane)
		var c *OutstandingCharge
		if w.charge.ID != "" {
			c = &OutstandingCharge{Kind: "lane", ID: r.LaneID, Host: r.Host, Pool: r.Pool, Size: w.charge.Resources, State: "reserved"}
			rows[w.charge.ID] = c
		} else {
			if lane.Allocation == "" {
				missing++
				continue
			}
			var grant string
			err = tx.QueryRow("SELECT grant_id FROM guarded_dir_grant_links WHERE request_key=? AND allocation_sha=?", w.requestKey, lane.Allocation).Scan(&grant)
			if err != nil && !errors.Is(err, sql.ErrNoRows) {
				return 0, err
			}
			if err == nil {
				c = rows["grant:"+grant]
				if lane.StockRequest != "" {
					c = rows["reservation:"+lane.StockRequest]
					if c != nil && c.Grant != grant {
						c.Condition = "conflict"
						c = nil
					}
				}
			}
			if c == nil || c.Host != w.Host || c.Pool != w.Pool || c.Lane != nil {
				if c != nil {
					c.Condition = "conflict"
				}
				missing++
				continue
			}
		}
		c.LaneID, c.Lane = r.LaneID, &lane
		if c.Stage != "expired" || lane.Stage == "conflict" {
			c.Stage = lane.Stage
		}
		var at string
		if err := tx.QueryRow("SELECT recorded_at FROM audit WHERE sequence=? AND kind='guarded_dir_lane_reserved' AND request_key=?", r.Sequence, r.LaneID).Scan(&at); err == nil {
			c.Since, _ = time.Parse(time.RFC3339Nano, at)
		} else if !errors.Is(err, sql.ErrNoRows) {
			return 0, err
		}
	}
	return missing, nil
}

func outstandingRows(tx *sql.Tx, view *OutstandingView) ([]OutstandingCharge, error) {
	var s BrokerGrantState
	var err error
	s.Config, view.Ready, _, _, err = sqliteMetadata(tx)
	if err != nil {
		return nil, err
	}
	if s.Reservations, err = sqliteReservations(tx); err != nil {
		return nil, err
	}
	if s.Inventory, err = sqliteInventory(tx); err != nil {
		return nil, err
	}
	if s.Released, err = sqliteReleasedKeys(tx); err != nil {
		return nil, err
	}
	if s.Grants, err = sqliteBrokerGrants(tx); err != nil {
		return nil, err
	}
	allocated, err := sqliteAllocationsWithGrants(tx, s.Config, s.Reservations, s.Inventory, s.Released)
	if err != nil {
		return nil, err
	}
	charges, err := brokerPlanningCharges(s)
	if err != nil {
		return nil, err
	}
	physical := map[string]InventoryResource{}
	for _, v := range s.Inventory {
		if v.ReservationKey != "" && !s.Released[v.ReservationKey] {
			physical["reservation:"+v.ReservationKey] = v
		} else {
			physical["inventory:"+v.Host+":"+v.ID] = v
		}
	}
	guarded, err := readGuardedDirRunnerStates(tx)
	if err != nil {
		return nil, err
	}
	rows := map[string]*OutstandingCharge{}
	for _, charge := range charges {
		kind, key, _ := strings.Cut(charge.ID, ":")
		c := &OutstandingCharge{ID: chargeReference(kind, key), Kind: kind, Host: charge.Host, Pool: charge.Pool, Size: charge.Resources}
		switch kind {
		case "inventory":
			item := physical[charge.ID]
			c.State = item.State
			if item.ReservationKey != "" {
				c.Request = chargeReference("reservation", item.ReservationKey)
				c.State = "orphan"
			}
		case "reservation":
			r := s.Reservations[key]
			c.State, c.Since, c.Request = r.State, r.CreatedAt, c.ID
			if state := guarded[key]; state != "" && c.State == "creating" {
				c.State = state
			}
			if item, ok := physical[charge.ID]; ok && item.State != c.State {
				c.State, c.Condition = "unknown", "conflict"
			}
		case "grant":
			c.State = "granted"
		default:
			return nil, ErrDenied
		}
		c.Stage = c.State
		rows[charge.ID] = c
	}
	for _, g := range s.Grants {
		if c := rows["grant:"+g.ID]; c != nil {
			c.Since, c.Grant = g.IssuedAt, c.ID
			if !view.ObservedAt.Before(g.Spec.ExpiresAt) {
				c.Stage = "expired"
			}
		} else if c := rows["reservation:"+g.RequestKey]; c != nil && g.State == "consumed" {
			c.Grant = chargeReference("grant", g.ID)
		}
	}
	view.UnmatchedLanes, err = joinOutstandingLanes(tx, rows)
	if err != nil {
		return nil, err
	}
	result, err := supplementalCharges(tx)
	if err != nil {
		return nil, err
	}
	for _, c := range rows {
		result = append(result, *c)
	}
	var total Resources
	for i := range result {
		c := &result[i]
		c.explain()
		if !accumulate(&total, c.Size) {
			return nil, ErrDenied
		}
	}
	if total != allocated.Global {
		return nil, errors.New("outstanding accounting mismatch")
	}
	return result, nil
}

func (c OutstandingCharge) matches(q OutstandingQuery) bool {
	if q.Host != "" && q.Host != c.Host || q.State != "" && q.State != c.State && q.State != c.Condition &&
		!(q.State == "held" && (c.State == "failed" || c.State == "unknown" || c.State == "orphan")) {
		return false
	}
	id := q.Identity
	if id == "" || id == c.ID || id == c.Request || id == c.Grant || id == c.LaneID || id == c.Pool {
		return true
	}
	l := c.Lane
	return l != nil && (id == l.JobID || id == l.RequestKey || id == l.Operation || id == l.Original || id == l.Allocation || id == l.RunnerID || id == l.RepositoryID || id == l.RunID || id == l.WorkflowID)
}

func (s *SQLiteStore) ReadOutstanding(ctx context.Context, q OutstandingQuery) (OutstandingView, error) {
	view := OutstandingView{Offset: q.Offset, Rows: []OutstandingCharge{}, Recent: []ReconciliationRecord{}}
	if !outstandingFilter.MatchString(q.Identity) || q.Host != "" && !validHostID(q.Host) || !outstandingFilter.MatchString(q.State) || q.Offset < 0 || q.Offset%OutstandingPageSize != 0 || q.Offset > 0 && q.Revision == "" || q.Revision != "" && !nonZeroDigest(q.Revision) {
		return view, ErrOutstandingQuery
	}
	severity := map[string]int64{"conflict": 6, "ownership": 5, "missing": 4, "retiring": 3, "provisioning": 2, "active": 1}
	value := func(c OutstandingCharge) int64 { return severity[c.Condition] }
	switch q.Sort {
	case "", "severity":
	case "age":
		value = func(c OutstandingCharge) int64 {
			if c.Since.IsZero() {
				return -1
			}
			return 0
		}
	case "cpu":
		value = func(c OutstandingCharge) int64 { return c.Size.CPU }
	case "ram":
		value = func(c OutstandingCharge) int64 { return c.Size.RAM }
	case "disk":
		value = func(c OutstandingCharge) int64 { return c.Size.Disk }
	case "runners":
		value = func(c OutstandingCharge) int64 { return c.Size.Runners }
	default:
		return view, ErrOutstandingQuery
	}
	var all []OutstandingCharge
	var head int64
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		if err := tx.QueryRow("SELECT coalesce(max(sequence),0) FROM audit").Scan(&head); err != nil {
			return err
		}
		view.ObservedAt = s.now().UTC()
		var err error
		all, err = outstandingRows(tx, &view)
		if err != nil {
			return err
		}
		records, err := tx.QueryContext(ctx, "SELECT sequence,kind,recorded_at FROM audit WHERE kind IN ('reconciliation_started','reconciliation_completed','reconciliation_incarnation_conflict') ORDER BY sequence DESC LIMIT 10")
		if err != nil {
			return err
		}
		defer records.Close()
		for records.Next() {
			var r ReconciliationRecord
			var at string
			if err := records.Scan(&r.Sequence, &r.Kind, &at); err != nil {
				return err
			}
			if r.At, err = time.Parse(time.RFC3339Nano, at); err != nil {
				return err
			}
			view.Recent = append(view.Recent, r)
		}
		return records.Err()
	})
	if err != nil {
		return view, err
	}
	sort.Slice(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if value(a) != value(b) {
			return value(a) > value(b)
		}
		if q.Sort == "age" && !a.Since.Equal(b.Since) {
			return a.Since.Before(b.Since)
		}
		return a.Kind+a.ID < b.Kind+b.ID
	})
	raw, err := json.Marshal(all)
	if err != nil {
		return view, err
	}
	view.Revision = evidenceDigest([]byte(fmt.Sprintf("outstanding/v1|%d|%t|%s|%s|%s|%s|%s", head, view.Ready, q.Identity, q.Host, q.State, q.Sort, evidenceDigest(raw))))
	if q.Revision != "" && view.Revision != q.Revision {
		return view, ErrOutstandingChanged
	}
	for _, c := range all {
		if !c.matches(q) {
			continue
		}
		if view.Matches >= q.Offset && len(view.Rows) < OutstandingPageSize {
			view.Rows = append(view.Rows, c)
		}
		view.Matches++
		if c.Condition == "missing" || c.Condition == "ownership" || c.Condition == "conflict" {
			view.Unknown++
		}
		if c.Since.IsZero() || c.Since.After(view.ObservedAt) {
			view.MissingAge++
		}
		if !accumulate(&view.Total, c.Size) {
			return view, ErrDenied
		}
	}
	if q.Offset > 0 && q.Offset >= view.Matches {
		return view, ErrOutstandingQuery
	}
	return view, nil
}
