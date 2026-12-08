package adminview

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
)

type boundedJournalRemote struct {
	pool                 garmapi.ManagedPool
	unknown, unavailable bool
}

func (r *boundedJournalRemote) ManagementIdentity() string { return strings.Repeat("b", 64) }
func (r *boundedJournalRemote) Snapshot(context.Context) (garmapi.ManagementSnapshot, error) {
	if r.unavailable {
		return garmapi.ManagementSnapshot{}, errors.New("unavailable")
	}
	return garmapi.ManagementSnapshot{Pools: []garmapi.ManagedPool{r.pool}, Repositories: []garmapi.ManagedRepository{}, WritesEnabled: true}, nil
}
func (r *boundedJournalRemote) Pool(context.Context, string) (garmapi.ManagedPool, error) {
	return r.pool, nil
}
func (r *boundedJournalRemote) Repository(context.Context, string) (garmapi.ManagedRepository, error) {
	return garmapi.ManagedRepository{}, garmapi.ErrManagementUnsafe
}
func (r *boundedJournalRemote) UpdateRepositoryBalancer(context.Context, string, string, string) (garmapi.ManagedRepository, error) {
	return garmapi.ManagedRepository{}, garmapi.ErrManagementUnsafe
}
func (r *boundedJournalRemote) UpdatePool(_ context.Context, _, _ string, u garmapi.PoolUpdate) (garmapi.ManagedPool, error) {
	if u.Priority != nil {
		r.pool.Priority = *u.Priority
	}
	r.pool.Fingerprint = fmt.Sprintf("%064x", r.pool.Priority+1)
	if r.unknown {
		return garmapi.ManagedPool{}, garmapi.ErrManagementOutcomeUnknown
	}
	return r.pool, nil
}

func TestGarmJournalLargeHistoryPreservesStatusAndNarrowedScopePrivacy(t *testing.T) {
	ctx := context.Background()
	poolID := "00000000-0000-4000-8000-000000000001"
	repoID := "00000000-0000-4000-8000-000000000002"
	tags := []string{}
	for i := 0; i < 100; i++ {
		tags = append(tags, strings.Repeat("\\\"", 125)+fmt.Sprintf("%06d", i))
	}
	remote := &boundedJournalRemote{pool: garmapi.ManagedPool{ID: poolID, ProviderName: "capacity", Fingerprint: fmt.Sprintf("%064x", 1), Enabled: true, Priority: 0, MaxRunners: 4, MinIdleRunners: 1, Generation: 1, Tags: tags}}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := garmmanagement.InitializeJournal(filepath.Join(dir, "journal.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	manager, err := garmmanagement.New(remote, journal)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 25; i++ {
		priority := uint64(i)
		request := fmt.Sprintf("%08x-0000-4000-8000-000000000000", i)
		if _, err := manager.UpdatePool(ctx, request, poolID, remote.pool.Fingerprint, garmapi.PoolUpdate{Priority: &priority}, "bounded history test"); err != nil {
			t.Fatal(err)
		}
	}
	remote.unknown = true
	priority := uint64(26)
	request := "00000026-0000-4000-8000-000000000000"
	if _, err := manager.UpdatePool(ctx, request, poolID, remote.pool.Fingerprint, garmapi.PoolUpdate{Priority: &priority}, "uncertain test"); err == nil {
		t.Fatal("uncertain fixture failed")
	}
	adapter, err := NewJournalledGarm(manager, true, []string{poolID}, nil)
	if err != nil {
		t.Fatal(err)
	}
	view, err := adapter.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	if len(encoded) > 2<<20 || !view.HistoryTruncated || len(view.History) == 0 || len(view.History) >= 25 || !view.WriteBlocked || view.Pending == nil || view.Pending.State != "unknown" || view.History[0].State != "unknown" {
		t.Fatalf("large history hid journal safety status: bytes=%d history=%d view=%+v", len(encoded), len(view.History), view)
	}
	if view.Pending.ResolutionAvailable {
		t.Fatal("stock write advertised receipt resolution")
	}
	remote.unavailable = true
	view, err = adapter.Snapshot(ctx)
	if err != nil || !view.WriteBlocked || view.SettingsAvailable || view.Pending == nil || view.Pending.State != "unknown" {
		t.Fatal("upstream outage hid durable block")
	}
	remote.unavailable = false
	narrowed, err := NewJournalledGarm(manager, true, nil, []string{repoID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := narrowed.ResolvePool(ctx, request); !errors.Is(err, garmapi.ErrManagementConflict) {
		t.Fatal("out-of-scope resolution allowed", err)
	}
	view, err = narrowed.Snapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.History) != 0 || len(view.Settings.Pools) != 0 || !view.WriteBlocked || view.Pending == nil || view.Pending.State != "unknown" || view.Pending.Target != "outside current scope" {
		t.Fatal("narrowed scope exposed former settings or lost global pending block")
	}
}

type failingOverviewRemote struct {
	*boundedJournalRemote
	onSnapshot func()
}

func (r *failingOverviewRemote) Snapshot(context.Context) (garmapi.ManagementSnapshot, error) {
	r.onSnapshot()
	return garmapi.ManagementSnapshot{}, errors.New("remote settings unavailable")
}

func TestGarmJournalUnavailableSettingsReadsTheCurrentHold(t *testing.T) {
	for _, mode := range []string{"new hold", "journal unreadable"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			const poolID = "00000000-0000-4000-8000-000000000001"
			const requestID = "00000001-0000-4000-8000-000000000000"
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "journal.db")
			journal, err := garmmanagement.InitializeJournal(path)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = journal.Close() })
			writerRemote := &boundedJournalRemote{unknown: true, pool: garmapi.ManagedPool{
				ID: poolID, ProviderName: "capacity", Fingerprint: fmt.Sprintf("%064x", 1),
				Enabled: true, MaxRunners: 4, MinIdleRunners: 1, Generation: 1,
			}}
			writer, err := garmmanagement.New(writerRemote, journal)
			if err != nil {
				t.Fatal(err)
			}
			remote := &failingOverviewRemote{
				boundedJournalRemote: &boundedJournalRemote{pool: writerRemote.pool},
				onSnapshot: func() {
					if mode == "journal unreadable" {
						if err := journal.Close(); err != nil {
							t.Fatal(err)
						}
						return
					}
					// Simulate a local request recording an unresolved result
					// while this overview is awaiting the remote settings.
					priority := uint64(1)
					if _, err := writer.UpdatePool(ctx, requestID, poolID, writerRemote.pool.Fingerprint,
						garmapi.PoolUpdate{Priority: &priority}, "simulate uncertain result"); !errors.Is(err, garmmanagement.ErrOutcomeUnknown) {
						t.Fatalf("could not establish the intervening hold: %v", err)
					}
				},
			}
			manager, err := garmmanagement.New(remote, journal)
			if err != nil {
				t.Fatal(err)
			}
			adapter, err := NewJournalledGarm(manager, true, []string{poolID}, nil)
			if err != nil {
				t.Fatal(err)
			}
			view, err := adapter.Snapshot(ctx)
			if mode == "journal unreadable" {
				if err == nil {
					t.Fatalf("unreadable current journal was presented as an available overview: %+v", view)
				}
				return
			}
			if err != nil || view.SettingsAvailable || view.WritesEnabled || !view.WriteBlocked ||
				view.Pending == nil || view.Pending.RequestID != requestID || view.Pending.State != "unknown" ||
				view.Pending.ResolutionAvailable {
				t.Fatalf("overview lost the intervening hold: %+v, %v", view, err)
			}
		})
	}
}
