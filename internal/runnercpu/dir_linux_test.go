package runnercpu

import (
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func dirApproval() Approval {
	a := approved()
	a.Services = nil
	a.DIR = []pressurepolicy.DIRSlice{
		{Name: "garmdira.slice", Inode: a.Boundary, Pools: []string{"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}},
		{Name: "garmdirb.slice", Inode: 112, Pools: []string{"bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"}},
	}
	return a
}
func TestDIRBudgetRestart(t *testing.T) {
	a := dirApproval()
	if !a.valid() {
		t.Fatal("invalid test enrollment")
	}
	x, y := &testBoundary{Reading: Reading{Limit: 5500}}, &testBoundary{Reading: Reading{Limit: 5500}}
	l := lanes{x, y}
	var j journal
	save := func(v journal) error { j = v; return nil }
	at := time.Unix(2100000000, 0)
	zero := uint64(0)
	sample := pressurepolicy.Counter{Boot: a.Boot, At: at.UnixMilli(), Online: 12, Instant: &zero}
	r, err := a.cycle(at, sample, l, &j, save)
	if err != nil || x.Limit != 50 || y.Limit != 50 || !r.Limited || !r.CoversDIR(a.DIR[1].Pools[0], "garmdirb.slice") || r.CoversDIR(a.DIR[0].Pools[0], "garmdirb.slice") {
		t.Fatal(r, err)
	}
	// Both directions of interrupted multi-file update converge to the lower total.
	for _, pair := range [][2]int64{{100, 601}, {601, 100}} {
		j.Applied, j.Pending = pair[0], pair[1]
		x.Limit, y.Limit = 301, 50
		if err := a.reconcile(l, &j, save); err != nil || x.Limit != 50 || y.Limit != 50 || j.Applied != 100 || j.Pending != 0 {
			t.Fatal(err, j)
		}
	}
	j.Pending = 601
	x.Limit, y.Limit = 301, 51
	if a.reconcile(l, &j, save) == nil || x.Limit != 301 {
		t.Fatal("external drift overwritten")
	}
	y.Limit = 50
	a.DIR[1].Inode++
	if a.reconcile(l, &j, save) == nil || x.Limit != 301 {
		t.Fatal("reused pending intent on replacement slice")
	}
}
func TestDIRScopeAndLayout(t *testing.T) {
	for _, change := range []func(*Approval){
		func(a *Approval) { a.DIR[1].Name = "system.slice" },
		func(a *Approval) { a.DIR[1].Name = "garm../other.slice" },
		func(a *Approval) { a.DIR[1].Inode = a.Boundary },
		func(a *Approval) { a.DIR[0].Pools = nil },
		func(a *Approval) { a.Floor = 10 },
		func(a *Approval) { a.Services = approved().Services },
	} {
		a := dirApproval()
		change(&a)
		if a.valid() {
			t.Fatal("accepted mixed or unowned layout")
		}
	}
	if dirScope.MatchString("unrelated.scope") || !dirScope.MatchString(`machine-dir\x2d`+strings.Repeat("a", 28)+".scope") {
		t.Fatal("unexpected nspawn scope match")
	}
}

func TestDIRNewBootRequiresNewWindow(t *testing.T) {
	a := dirApproval()
	now := time.Unix(2100000000, 0)
	c := pressurepolicy.Counter{At: now.UnixMilli(), Boot: a.Boot, Online: 12}
	l := lanes{&testBoundary{Reading: Reading{Limit: 5500}}, &testBoundary{Reading: Reading{Limit: 5500}}}
	oldBoot := strings.Repeat("a", 64)
	old := pressurepolicy.Counter{At: now.Add(-time.Minute).UnixMilli(), Boot: oldBoot, Online: 12}
	j := journal{Boundary: 77, Boot: oldBoot, Applied: 5000, Samples: []pressurepolicy.Counter{old}}
	r, err := a.cycle(now, c, l, &j, func(journal) error { return nil })
	if err != nil || !r.Limited || r.Managed != nil || len(j.Samples) != 2 || j.Samples[0].Boot != oldBoot || r.Applied != a.Floor {
		t.Fatal("old boot credited", r, err)
	}
}
