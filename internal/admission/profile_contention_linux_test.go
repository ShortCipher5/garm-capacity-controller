package admission

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSQLiteProfileRemapCompetesWithGrantAdmission(t *testing.T) {
	ctx := t.Context()
	f, edit, observed, policies := poolProfileFixture(t)
	s := f.store
	old, err := s.RegisterBrokerPoolProfile(ctx, edit, observed, policies)
	if err != nil {
		t.Fatal(err)
	}
	reconcileSQLite(t, s, nil)
	held := reserveDispatch(t, s, "held")
	if err := s.RecordState(ctx, held.Key, "unknown"); err != nil {
		t.Fatal(err)
	}
	batch := func(id string) BrokerGrantBatch {
		v, err := s.ReadBrokerGrantState(ctx)
		if err != nil {
			t.Fatal(err)
		}
		now := s.now().UTC()
		spec := BrokerGrantSpec{Authority: old.Authority, Host: "a", HostBindingSequence: old.Domains[0].HostBindingSequence,
			Resources: old.Resources, Execution: old.Execution, ExpiresAt: now.Add(time.Hour)}
		return BrokerGrantBatch{ID: strings.Repeat(id, 64), ExpectedSequence: v.Sequence,
			PolicyRevision: v.Policy.Revision, Grants: []BrokerGrantSpec{spec}, EvidenceNotBefore: &now}
	}
	if _, err := s.IssueBrokerGrants(ctx, batch("a")); err != nil {
		t.Fatal(err)
	}
	edit.ExpectedProfileSequence = old.Sequence
	edit.ExpectedResources = Resources{CPU: 2000, RAM: 2048, Disk: 8192, Runners: 1}
	if err := s.ProfileUpsert(ctx, edit.SizeProfile, 2000, 2048, 8192); err != nil {
		t.Fatal(err)
	}
	candidate := batch("b")
	other, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	start := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		<-start
		_, err := other.RegisterBrokerPoolProfile(ctx, edit, observed, policies)
		done <- err
	}()
	close(start)
	grants, issueErr := s.IssueBrokerGrants(ctx, candidate)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if issueErr != nil && !errors.Is(issueErr, ErrBrokerConflict) {
		t.Fatal(issueErr)
	}
	n := int64(1)
	if issueErr == nil {
		n++
	}
	if int64(len(grants)) != n-1 {
		t.Fatal("unexpected admission receipt", issueErr, grants)
	}
	before := sqliteSnapshot(t, s)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after := sqliteSnapshot(t, reopened)
	if !reflect.DeepEqual(before.Reservations, after.Reservations) || !reflect.DeepEqual(before.Audit, after.Audit) ||
		!reflect.DeepEqual(before.Allocated, after.Allocated) || after.Reservations[held.Key].State != "unknown" {
		t.Fatal("restart changed obligations or audit")
	}
	v, err := reopened.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	current := v.PoolProfiles[profilePool]
	if current.Resources != edit.ExpectedResources || current.Previous != old.Sequence || int64(len(v.Grants)) != n {
		t.Fatal("profile or grant count mismatch", current, v.Grants)
	}
	for _, g := range v.Grants {
		if g.Spec.Resources != old.Resources || g.State != "unused" || g.issuedSequence >= current.Sequence {
			t.Fatal("mixed revision or repriced grant", g)
		}
	}
	want := Resources{CPU: n * 1000, RAM: n * 1024, Disk: n * 4096, Runners: n}
	if v.Allocated.Pools[profilePool] != want || !accumulate(&want, held.Resources) ||
		v.Allocated.Global != want || v.Allocated.Hosts["a"] != want {
		t.Fatal("charge conservation", v.Allocated)
	}
	var issued int64
	for _, event := range after.Audit {
		if event.Kind == "broker_grants_issued" {
			issued++
			if event.Sequence >= current.Sequence {
				t.Fatal("old size admitted after remap")
			}
		}
	}
	if issued != n {
		t.Fatal("grant and audit count differ", n, issued)
	}
}

func TestSQLiteMixedFleetSimultaneousFitAndRestart(t *testing.T) {
	ctx := t.Context()
	cfg := fixture(time.Now())
	cfg.Global = Resources{CPU: 6000, RAM: 6000, Disk: 6000, Runners: 6}
	p := cfg.Pools["app"]
	p.Budget = cfg.Global
	cfg.Pools["app"] = p
	a, b := cfg.Hosts["a"], cfg.Hosts["b"]
	a.Budget = Resources{CPU: 1000, RAM: 3000, Disk: 1000, Runners: 2}
	b.Budget = Resources{CPU: 3000, RAM: 1000, Disk: 3000, Runners: 2}
	cfg.Hosts["a"], cfg.Hosts["b"] = a, b
	s := sqliteFixtureStore(t, cfg, true)
	other, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	start := make(chan struct{})
	results := make(chan error, 2)
	for host, store := range map[string]*SQLiteStore{"a": s, "b": other} {
		go func() {
			<-start
			r := Request{Key: host, Pool: "app", Host: host, Resources: Resources{CPU: 500, RAM: 500, Disk: 500, Runners: 1}}
			_, err := store.Admit(ctx, r)
			results <- err
		}()
	}
	close(start)
	for range 2 {
		if err := <-results; err != nil {
			t.Fatal(err)
		}
	}
	// Each host has one slot. The same large job fits the aggregate
	// headroom but neither actual host. Repeated attempts retain charges.
	for _, host := range []string{"a", "b"} {
		r := Request{Key: "large", Host: host, Pool: "app", Resources: Resources{CPU: 1000, RAM: 1000, Disk: 500, Runners: 1}}
		if _, err := s.Admit(ctx, r); !errors.Is(err, ErrDenied) {
			t.Fatal("fragmented request admitted", host, err)
		}
	}
	for _, size := range []Resources{{501, 500, 500, 1}, {500, 2501, 500, 1}, {500, 500, 501, 1}, {500, 2500, 500, 1}} {
		_, err := s.Admit(ctx, Request{Key: "edge", Host: "a", Pool: "app", Resources: size})
		if size == (Resources{500, 2500, 500, 1}) && err != nil || size != (Resources{500, 2500, 500, 1}) && !errors.Is(err, ErrDenied) {
			t.Fatal("one-unit boundary", size, err)
		}
	}
	before := sqliteSnapshot(t, s)
	if err := other.Close(); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := OpenSQLite(s.path, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	after := sqliteSnapshot(t, reopened)
	if len(after.Reservations) != 3 || after.Allocated.Hosts["a"] != a.Budget ||
		!reflect.DeepEqual(after.Reservations, before.Reservations) || !reflect.DeepEqual(after.Audit, before.Audit) ||
		!reflect.DeepEqual(after.Allocated, before.Allocated) {
		t.Fatal("restart diverged", after)
	}
}
