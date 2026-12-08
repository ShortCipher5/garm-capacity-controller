package garmmanagement

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

type fixtureCustodiedSource struct {
	identity   string
	reads      int
	onSnapshot func() error
}

func (f *fixtureCustodiedSource) ManagementIdentity() string { return f.identity }
func (f *fixtureCustodiedSource) Snapshot(context.Context) (garmapi.ManagementSnapshot, error) {
	f.reads++
	if f.onSnapshot != nil {
		if err := f.onSnapshot(); err != nil {
			return garmapi.ManagementSnapshot{}, err
		}
	}
	return garmapi.ManagementSnapshot{WritesEnabled: true}, nil
}

func TestCustodiedSettingsViewRequiresExactExistingIdentityAndOriginalConnection(t *testing.T) {
	ctx := t.Context()
	ordinary, journal, remote, path := setup(t)
	remote.fail = errors.New("fixture lost original write outcome")
	if _, err := ordinary.UpdatePool(ctx, requestID, poolID, fingerprint, structPoolPriority(2), "hold original intent"); !errors.Is(err, ErrOutcomeUnknown) {
		t.Fatalf("ordinary writer behavior changed: %v", err)
	}
	lock := makeWriterLock(t)
	pin, err := InspectWriterCustody(ctx, path, journal.Lineage(), lock)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := OpenWriterCustody(ctx, path, journal.Lineage(), writerPin(lock, pin))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()

	original := &fixtureCustodiedSource{identity: remote.ManagementIdentity()}
	wrong := &fixtureCustodiedSource{identity: strings.Repeat("d", 64)}
	for _, tc := range []struct {
		name   string
		source *fixtureCustodiedSource
		j      *Journal
		want   error
	}{
		{"missing source identity", &fixtureCustodiedSource{}, holder.Journal(), ErrWriterCheckpointMismatch},
		{"different source identity", wrong, holder.Journal(), ErrWriterCheckpointMismatch},
		{"different journal handle at same path", original, journal, ErrWriterCustodyUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reader, err := NewCustodiedSettingsView(ctx, tc.source, holder, tc.j)
			if reader != nil || !errors.Is(err, tc.want) || tc.source.reads != 0 {
				t.Fatalf("invalid protected source/connection read or bound: %v %v", reader, err)
			}
		})
	}

	reader, err := NewCustodiedSettingsView(ctx, original, holder, holder.Journal())
	if err != nil || original.reads != 0 {
		t.Fatalf("matching local preflight read upstream or refused: %v", err)
	}
	exposesMutation := func(v any) bool {
		_, ok := v.(interface {
			UpdatePool(context.Context, string, string, string, garmapi.PoolUpdate, string) (garmapi.ManagedPool, error)
		})
		return ok
	}
	if exposesMutation(reader) || !exposesMutation(ordinary) {
		t.Fatal("protected and ordinary settings capacities not separated")
	}
	status, err := reader.Status(ctx)
	if err != nil || !status.WriteBlocked || len(status.Pending) != 1 || status.Pending[0].RequestID != requestID || status.Pending[0].State != "unknown" {
		t.Fatalf("removed original hold: %+v %v", status, err)
	}
	history, err := reader.RecentScopedIntents(ctx, 10, []string{poolID}, nil)
	if err != nil || len(history) != 1 || history[0].RequestID != requestID {
		t.Fatalf("lost matching read-only history: %+v %v", history, err)
	}
	history, err = reader.RecentScopedIntents(ctx, 10, nil, []string{repoID})
	if err != nil || len(history) != 0 {
		t.Fatalf("read-only view widened history scope: %+v %v", history, err)
	}
	snapshot, err := reader.Snapshot(ctx)
	if err != nil || snapshot.WritesEnabled || !snapshot.Status.WriteBlocked || original.reads != 1 {
		t.Fatalf("read-only snapshot advertised write or lost hold: %+v %v", snapshot, err)
	}
	if after, err := holder.CheckedCheckpoint(ctx, holder.Journal()); err != nil || after != pin {
		t.Fatal("protected view modified original checkpoint", err)
	}

	original.identity = wrong.identity
	assertCustodiedReadsRefused(t, reader, original, ErrWriterCheckpointMismatch)
	original.identity = remote.ManagementIdentity()
	// The same database remains readable when the supervised identity drifts
	// during a nominally successful read. Only the final bracket can refuse.
	original.onSnapshot = func() error { original.identity = wrong.identity; return nil }
	if snapshot, err := reader.Snapshot(ctx); !errors.Is(err, ErrWriterCheckpointMismatch) || snapshot.Status.Pending != nil || original.reads != 2 {
		t.Fatalf("successful GET with moved source escaped original identity: %+v %v", snapshot, err)
	}
	original.identity = remote.ManagementIdentity()
	// During an otherwise successful settings exchange, withdraw the real
	// local owner. No snapshot may escape that original custody bracket.
	original.onSnapshot = holder.Close
	if snapshot, err := reader.Snapshot(ctx); err == nil || snapshot.Status.Pending != nil || snapshot.WritesEnabled || original.reads != 3 {
		t.Fatalf("nominally successful GET escaped expired local custody: %+v %v", snapshot, err)
	}
	assertCustodiedReadsRefused(t, reader, original, ErrWriterCustodyUnavailable)
	if after, err := InspectWriterCustody(ctx, path, journal.Lineage(), lock); err != nil || after != pin {
		t.Fatal("view refusal changed the original local checkpoint", err)
	}
}

func assertCustodiedReadsRefused(t *testing.T, view *CustodiedSettingsView, source *fixtureCustodiedSource, want error) {
	t.Helper()
	ctx := t.Context()
	reads := source.reads
	if snapshot, err := view.Snapshot(ctx); !errors.Is(err, want) || snapshot.Status.Pending != nil || snapshot.WritesEnabled {
		t.Fatal("unowned settings snapshot exposed", err)
	}
	if status, err := view.Status(ctx); !errors.Is(err, want) || status.Pending != nil || status.WriteBlocked {
		t.Fatal("unowned settings status exposed", err)
	}
	if rows, err := view.RecentScopedIntents(ctx, 10, []string{poolID}, nil); !errors.Is(err, want) || rows != nil {
		t.Fatal("unowned scoped history exposed", err)
	}
	if source.reads != reads {
		t.Fatal("refused local custody reached upstream")
	}
}

func TestCustodiedSettingsPreflightRefusesMissingBindingWithoutInitializing(t *testing.T) {
	ctx := t.Context()
	_, journal, remote, path := setup(t)
	lock := makeWriterLock(t)
	cp, err := InspectWriterCustody(ctx, path, journal.Lineage(), lock)
	if err != nil {
		t.Fatal(err)
	}
	holder, err := OpenWriterCustody(ctx, path, journal.Lineage(), writerPin(lock, cp))
	if err != nil {
		t.Fatal(err)
	}
	defer holder.Close()

	// Emulate incomplete locally restored state in the disposable database,
	// not an independent custodian or a qualified recovery. Keep the same inode.
	before, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := journal.db.ExecContext(ctx, "DELETE FROM binding WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	source := &fixtureCustodiedSource{identity: remote.ManagementIdentity()}
	if view, err := NewCustodiedSettingsView(ctx, source, holder, holder.Journal()); view != nil || !errors.Is(err, ErrWriterCheckpointMismatch) || source.reads != 0 {
		t.Fatal("missing original journal binding became eligible", err)
	}
	after, err := os.Stat(path)
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("fixture did not test missing binding in original inode", err)
	}
	var rows int
	if err := journal.db.QueryRowContext(ctx, "SELECT count(*) FROM binding").Scan(&rows); err != nil || rows != 0 {
		t.Fatal("preflight initialized a missing journal binding", rows, err)
	}
}
