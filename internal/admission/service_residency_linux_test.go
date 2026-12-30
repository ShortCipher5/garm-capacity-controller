package admission

import (
	"database/sql"
	"errors"
	"testing"
	"time"
)

func TestMeteredOwnerAndProtectedTime(t *testing.T) {
	base := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	minute := int64(time.Minute / time.Millisecond)
	week := 7 * 24 * 60
	interval := func(id, repo string, start, end int) costPeriod {
		return costPeriod{billingPart: billingPart{Repo: repo, Slots: 1}, ID: id, From: base.UnixMilli() + int64(start)*minute, End: base.UnixMilli() + int64(end)*minute}
	}
	costs := []costPeriod{
		interval("loan", "a", week-1, week),
		interval("loan", "b", week, week+2),
		interval("protected", "a", week, week+3),
		interval("overlap", "a", week, week+1),
		interval("later", "b", week, week+8),
		interval("unlinked", "", week, week+4),
	}
	owners := map[string]originalUsage{
		"loan":      {repo: "a", loanFrom: costs[0].From},
		"protected": {repo: "a", protectedCap: 1},
		"overlap":   {repo: "a", protectedCap: 1},
		"later":     {repo: "b", protectedCap: -1},
		"unlinked":  {},
	}
	through := base.AddDate(0, 0, 14)
	fleet, err := residencyByPeriod(costs, owners, "", base, through)
	if err != nil {
		t.Fatal(err)
	}
	var total, owned, shared, unknown, unattributed int64
	for _, row := range fleet {
		total += row.Total
		owned += row.Owned
		shared += row.Borrowed
		unknown += row.ProtectionUnknown
		unattributed += row.Unattributed
	}
	if total != 19*minute || owned != 12*minute || shared != 3*minute || unknown != 8*minute || unattributed != 4*minute {
		t.Fatalf("fleet totals %+v", fleet)
	}
	scoped, err := residencyByPeriod(costs, owners, "repository/a", base, through)
	if err != nil || len(scoped) != 2 || scoped[0].Borrowed != minute || scoped[1].Borrowed != 2*minute || scoped[1].Protected != 3*minute || scoped[1].Total != 6*minute {
		t.Fatalf("scoped totals %+v %v", scoped, err)
	}
}

func TestOriginalMeteredOwnerSurvivesTransfer(t *testing.T) {
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	discard := errors.New("discard synthetic metering catalog")
	err := s.transaction(t.Context(), func(tx *sql.Tx) error {
		if _, err := costIntervals.check(tx, true); err != nil {
			return err
		}
		now := time.Now()
		seq, err := nativeAuditSequence(tx, "reserved", "first", now)
		if err != nil {
			return err
		}
		if err := insertCost(tx, "first", now, seq, billingPart{Repo: "a", Slots: 1}); err != nil {
			return err
		}
		if _, err := tx.Exec("UPDATE cost_intervals SET ends=? WHERE charge='first'", now.Add(time.Minute).UnixMilli()); err != nil {
			return err
		}
		if err := insertCost(tx, "first", now.Add(time.Minute), seq, billingPart{Repo: "b", Slots: 1}); err != nil {
			return err
		}
		owners, err := originalUsageByCharge(tx, []costPeriod{{ID: "first"}})
		if err != nil || owners["first"].repo != "a" {
			t.Fatalf("retroactive owner %+v %v", owners, err)
		}
		return discard
	})
	if !errors.Is(err, discard) {
		t.Fatalf("unexpected setup result %v", err)
	}
}
