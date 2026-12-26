package main

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// recoveryExample creates private teaching material only in a new directory.
// It takes no ledger, runtime identity, transport or external inventory as input.
func recoveryExample(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	ctx := context.Background()
	budget := admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}
	store, err := admission.OpenSQLite(filepath.Join(dir, "simulation.db"), admission.Config{
		Global: budget, MaxObservationAge: 5 * time.Minute,
		Hosts: map[string]admission.Host{"synthetic": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"sample": {Budget: budget, Hosts: []string{"synthetic"}}},
	})
	if err != nil {
		return err
	}
	defer store.Close()
	barrier, err := store.BeginReconciliation(ctx)
	if err != nil {
		return err
	}
	inventory := admission.InventorySnapshot{Hosts: []admission.HostObservation{
		{Host: "synthetic", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true},
	}}
	if err := store.CompleteReconciliation(ctx, barrier, inventory); err != nil {
		return err
	}
	request := func(k string) admission.Request {
		return admission.Request{Key: k, Pool: "sample", Host: "synthetic", Resources: admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}}
	}
	for _, name := range []string{"pending", "obsolete", "cancelled"} {
		if _, err := store.Admit(ctx, request(name)); err != nil {
			return err
		}
	}
	if _, err := store.CancelUndispatched(ctx, request("cancelled")); err != nil {
		return err
	}
	first := filepath.Join(dir, "original.db")
	if err := store.BackupSQLite(ctx, first); err != nil {
		return err
	}
	if err := store.RecordState(ctx, "obsolete", "unknown"); err != nil {
		return err
	}
	if _, err := store.Admit(ctx, request("later")); err != nil {
		return err
	}
	if err := store.BackupSQLite(ctx, filepath.Join(dir, "later.db")); err != nil {
		return err
	}
	return admission.RestoreSQLite(ctx, first, filepath.Join(dir, "disabled.db"))
}
