package runnercpu

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func weighted() Approval {
	a := dirApproval()
	a.DIR[0].Weight = 3
	a.DIR[1].Weight = 1
	return a
}

func TestWeightedBorrowAndRecovery(t *testing.T) {
	a := weighted()
	a.Step = 1000
	old := []Reading{{Limit: 5500}, {Limit: 5500}}
	v := a.distribute(old, old, []int64{5000, 0}, 11000)
	if v[0] != 6500 || v[1] != 4500 {
		t.Fatal(v)
	}
	// Even a formerly idle, lower-weight lane can reclaim a useful share.
	for i := 0; i < 10; i++ {
		for k := range old {
			old[k].Limit = v[k]
		}
		v = a.distribute(old, old, []int64{old[0].Limit, old[1].Limit}, 11000)
	}
	if v[0] != 8225 || v[1] != 2775 {
		t.Fatal(v)
	}
	if v = a.distribute(old, old, []int64{0, 5000}, 100); v[0] != 50 || v[1] != 50 {
		t.Fatal(v)
	}
}

func TestTransferRequiresPositiveReductionAndExactRecovery(t *testing.T) {
	a := weighted()
	x, y := &testBoundary{Reading: Reading{Limit: 5500}}, &testBoundary{Reading: Reading{Limit: 5500}, mismatch: true}
	l := lanes{x, y}
	j := journal{Layout: a.layout(), Boot: a.Boot, Boundary: a.Boundary, Applied: 11000, Pending: 11000, Shares: []int64{5500, 5500}, Intent: []int64{6500, 4500}}
	if l.transfer(j.Shares, j.Intent) == nil || x.writes != 0 {
		t.Fatal("increased without verified reduction")
	}
	y.mismatch = false
	y.Limit = 4500
	save := func(journal) error { return nil }
	x.Limit = 5501
	if a.reconcile(l, &j, save) == nil {
		t.Fatal("external drift accepted")
	}
	x.Limit = 5500
	if err := a.reconcile(l, &j, save); err != nil || x.Limit != 5500 || y.Limit != 4500 || j.Applied != 10000 || j.Pending != 0 {
		t.Fatal(err, j)
	}
}

func TestWeightedJournalAndReset(t *testing.T) {
	a := weighted()
	a.Policy.Windows[0].Minutes = 5
	a.Policy.Instant = 10000
	x, y := &testBoundary{Reading: Reading{Limit: 5500}}, &testBoundary{Reading: Reading{Limit: 5500}}
	l := lanes{x, y}
	var disk []byte
	var j journal
	zero := uint64(0)
	now := time.Unix(2100000000, 0)
	for i := 0; i < 15; i++ {
		if i > 0 {
			j = journal{}
			if err := json.Unmarshal(disk, &j); err != nil {
				t.Fatal(err)
			}
		}
		x.Usage += x.Limit * 30000
		y.Usage += 30000
		if i == 14 {
			y.Usage = 0
		}
		c := pressurepolicy.Counter{Boot: a.Boot, At: now.UnixMilli(), Online: 12, Instant: &zero, Ticks: [8]uint64{uint64(10000 * i), 0, 0, uint64(26000 * i)}}
		r, e := a.cycle(now, c, l, &j, func(v journal) error { var err error; disk, err = json.Marshal(v); return err })
		if e != nil || !r.ValidShares() || r.Applied != x.Limit+y.Limit {
			t.Fatal(i, r, e)
		}
		if i == 13 && (x.Limit <= y.Limit || r.Usage[1] != 1 || r.Other == nil || *r.Other <= 0) {
			t.Fatal(r)
		}
		if i == 14 && (!r.Limited || r.Managed != nil) {
			t.Fatal("reset hidden by increasing peer counter", r)
		}
		now = now.Add(30 * time.Second)
	}
}

func TestThreeLaneLenderDoesNotBiasPeer(t *testing.T) {
	a := weighted()
	a.DIR[0].Weight = 1
	a.DIR = append(a.DIR, pressurepolicy.DIRSlice{Name: "garmdirc.slice", Inode: 113, Weight: 1, Pools: a.DIR[0].Pools})
	a.Step = 9000
	a.Floor = 300
	rows := []Reading{{Limit: 3000}, {Limit: 3000}, {Limit: 3000}}
	for idle := range rows {
		use := []int64{2800, 2800, 2800}
		use[idle] = 0
		v := a.distribute(rows, rows, use, 9000)
		if v[idle] != 100 || v[(idle+1)%3] != 4450 || v[(idle+2)%3] != 4450 {
			t.Fatal(idle, v)
		}
	}
}
