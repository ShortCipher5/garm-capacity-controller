package pressurehold

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

func TestSnapshotExactRosterIndependentTransitions(t *testing.T) {
	ctx := context.Background()
	db, err := sql.Open("sqlite3", filepath.Join(t.TempDir(), "holds.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	s, err := Open(ctx, db)
	if err != nil {
		t.Fatal(err)
	}
	d := func(char string) string { return strings.Repeat(char, 64) }
	a, b := RosterHost{"a", d("a")}, RosterHost{"b", d("b")}
	now := time.Unix(1000, 0)
	if err := s.Latch(ctx, a.Host, 0, d("c"), now); err != nil {
		t.Fatal(err)
	}
	if partial, err := s.Snapshot(ctx, []RosterHost{a, b}); !errors.Is(err, ErrUninitialized) || len(partial.Hosts) != 0 || partial.Token != ([32]byte{}) {
		t.Fatalf("incomplete roster escaped: %+v %v", partial, err)
	}
	if err := s.Latch(ctx, b.Host, 0, d("d"), now); err != nil {
		t.Fatal(err)
	}
	first, err := s.Snapshot(ctx, []RosterHost{b, a})
	if err != nil || len(first.Hosts) != 2 || first.Hosts[0].Host != "a" {
		t.Fatalf("%+v %v", first, err)
	}
	same, err := s.Snapshot(ctx, []RosterHost{a, b})
	if err != nil || first.Token != same.Token {
		t.Fatal("caller order changed token", err)
	}
	one, err := s.Snapshot(ctx, []RosterHost{a})
	if err != nil || one.Token == first.Token {
		t.Fatal("removed host retained same token", err)
	}
	later := now.Add(time.Second)
	if err := s.Recover(ctx, b.Host, 1, d("e"), d("f"), later, later, later.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	next, err := s.Snapshot(ctx, []RosterHost{a, b})
	if err != nil || next.Token == first.Token || next.Hosts[0] != first.Hosts[0] || next.Hosts[1].Held || next.Hosts[1].Revision != 2 {
		t.Fatalf("%+v %v", next, err)
	}
	b.BindingDigest = d("0")
	rebound, err := s.Snapshot(ctx, []RosterHost{a, b})
	if err != nil || rebound.Token == next.Token || rebound.Hosts[1].Held != next.Hosts[1].Held {
		t.Fatal("binding not isolated", err)
	}
	if _, err := s.Snapshot(ctx, []RosterHost{a, a}); !errors.Is(err, ErrInvalid) {
		t.Fatal(err)
	}
}
