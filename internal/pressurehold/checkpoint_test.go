package pressurehold

import (
	"context"
	"database/sql"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

type checkpointRead func(context.Context) (EnrollmentCheckpoint, error)

func (f checkpointRead) Current(ctx context.Context) (EnrollmentCheckpoint, error) {
	return f(ctx)
}

func TestAdvisoryEnrollmentCheckpoint(t *testing.T) {
	base := EnrollmentCheckpoint{[32]byte{1}, 11, []RosterHost{{"alpha", strings.Repeat("a", 64)}, {"beta", strings.Repeat("b", 64)}}}
	unavailable := errors.New("restore in progress")
	run := func(start EnrollmentCheckpoint, end EnrollmentCheckpoint, readErr error) ([32]byte, error) {
		reads := 0
		return advisoryCheckpoint(context.Background(), checkpointRead(func(context.Context) (EnrollmentCheckpoint, error) {
			reads++
			if reads == 1 {
				return start, nil
			}
			return end, readErr
		}), func(_ context.Context, hs []RosterHost) (Snapshot, error) {
			if !slices.Equal(hs, base.Roster) {
				t.Fatalf("wrong roster: %v", hs)
			}
			return Snapshot{Token: [32]byte{99}}, nil
		})
	}
	first, err := run(base, base, nil)
	if err != nil || first == ([32]byte{}) {
		t.Fatalf("valid capture: %v", err)
	}
	next := base
	next.Generation += 2 // A -> B -> A; local state is byte-identical.
	second, err := run(next, next, nil)
	if err != nil || first == second {
		t.Fatalf("generation reuse: %v", err)
	}
	rev := base
	rev.Roster = slices.Clone(base.Roster)
	slices.Reverse(rev.Roster)
	if token, err := run(rev, base, nil); err != nil || token != first {
		t.Fatalf("order changed token: %v", err)
	}
	other := base
	other.Authority = [32]byte{2}
	alias := base
	alias.Roster = []RosterHost{{"Alpha", strings.Repeat("a", 64)}}
	changed := base
	changed.Roster = slices.Clone(base.Roster)
	changed.Roster[0].BindingDigest = strings.Repeat("c", 64)
	for _, end := range []EnrollmentCheckpoint{next, other, alias, changed, {}} {
		if token, err := run(base, end, nil); err == nil || token != ([32]byte{}) {
			t.Fatal("unstable or invalid authority yielded a token")
		}
	}
	if token, err := run(base, base, unavailable); !errors.Is(err, unavailable) || token != ([32]byte{}) {
		t.Fatal("authority outage yielded a token")
	}
}

func TestStoreAdvisoryCheckpointSQLite(t *testing.T) {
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
	d := strings.Repeat("a", 64)
	host := RosterHost{"alpha", d}
	source := checkpointRead(func(context.Context) (EnrollmentCheckpoint, error) {
		return EnrollmentCheckpoint{[32]byte{1}, 1, []RosterHost{host}}, nil
	})
	var zero [32]byte
	if token, err := s.AdvisoryCheckpoint(ctx, source); !errors.Is(err, ErrUninitialized) || token != zero {
		t.Fatalf("empty local store yielded checkpoint: %x %v", token, err)
	}
	now := time.Unix(1000, 0)
	if err := s.Latch(ctx, host.Host, 0, d, now); err != nil {
		t.Fatal(err)
	}
	first, err := s.AdvisoryCheckpoint(ctx, source)
	if err != nil || first == zero {
		t.Fatalf("committed hold did not yield checkpoint: %x %v", first, err)
	}
	later := now.Add(time.Second)
	if err := s.Recover(ctx, host.Host, 1, strings.Repeat("b", 64), d, later, later, later.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	second, err := s.AdvisoryCheckpoint(ctx, source)
	if err != nil || second == zero || second == first {
		t.Fatalf("committed recovery did not invalidate checkpoint: %x %v", second, err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if token, err := s.AdvisoryCheckpoint(canceled, source); !errors.Is(err, context.Canceled) || token != zero {
		t.Fatalf("canceled context yielded checkpoint: %x %v", token, err)
	}
}
