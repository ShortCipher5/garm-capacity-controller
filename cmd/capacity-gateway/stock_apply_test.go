package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
)

func validStockApplyConfig(t *testing.T, journal string) *stockApplyConfiguration {
	t.Helper()
	digest := sha256.Sum256([]byte("configured value"))
	identity := sha256.Sum256([]byte("bound controller instance"))
	scope := sha256.Sum256([]byte("reviewed scope"))
	return &stockApplyConfiguration{Journal: journal, Lineage: hex.EncodeToString(digest[:]), Identity: hex.EncodeToString(identity[:]), Scope: hex.EncodeToString(scope[:])}
}

func TestStockApplyConfigurationValidation(t *testing.T) {
	if validateStockApplyConfiguration(nil) != nil {
		t.Fatal("absent configuration rejected")
	}
	valid := validStockApplyConfig(t, "/nonexistent/journal.sqlite3")
	if validateStockApplyConfiguration(valid) != nil {
		t.Fatal("valid configuration rejected")
	}
	for name, mutate := range map[string]func(*stockApplyConfiguration){
		"missing journal":   func(c *stockApplyConfiguration) { c.Journal = "" },
		"uppercase lineage": func(c *stockApplyConfiguration) { c.Lineage = strings.ToUpper(c.Lineage) },
		"short identity":    func(c *stockApplyConfiguration) { c.Identity = c.Identity[:62] },
		"non-hex scope":     func(c *stockApplyConfiguration) { c.Scope = strings.Repeat("g", 64) },
		"zero scope":        func(c *stockApplyConfiguration) { c.Scope = strings.Repeat("0", 64) },
		"missing scope":     func(c *stockApplyConfiguration) { c.Scope = "" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := validStockApplyConfig(t, "/nonexistent/journal.sqlite3")
			mutate(candidate)
			if validateStockApplyConfiguration(candidate) == nil {
				t.Fatal("invalid configuration admitted")
			}
		})
	}
}

func TestConfiguredStockApplyFailClosedOnMissingJournal(t *testing.T) {
	runtime, cleanup, err := configuredStockApply(validStockApplyConfig(t, filepath.Join(t.TempDir(), "missing.sqlite3")))
	if err != nil || runtime == nil {
		t.Fatal("missing journal refused startup instead of fail-closed veto", runtime, err)
	}
	defer cleanup()
	if err := runtime.AdmitScopeWork(context.Background(), [sha256.Size]byte{1}, time.Now().UTC()); !errors.Is(err, brokerinput.ErrStockApplyJournal) {
		t.Fatal("missing journal admitted work", err)
	}
	if _, err := runtime.StockApplyView(context.Background()); !errors.Is(err, brokerinput.ErrStockApplyJournal) {
		t.Fatal("missing journal rendered a view", err)
	}
	var gate brokerinput.StockApplyGate = runtime
	if gate == nil {
		t.Fatal("runtime does not satisfy the advisory gate")
	}
	var source interface {
		StockApplyView(context.Context) (brokerinput.StockApplyView, error)
	} = runtime
	if source == nil {
		t.Fatal("runtime does not satisfy the admin view source")
	}
}

func TestConfiguredStockApplyReadsBoundJournal(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(directory, "stock-apply.sqlite3")
	journal, err := brokerinput.InitializeStockApplyJournal(path)
	if err != nil {
		t.Fatal(err)
	}
	lineage := journal.Lineage()
	identityBytes := sha256.Sum256([]byte("bound controller instance"))
	controller, err := brokerinput.NewStockApplyController(journal, hex.EncodeToString(identityBytes[:]))
	if err != nil {
		t.Fatal(err)
	}
	scopeBytes := sha256.Sum256([]byte("reviewed scope"))
	now := time.Now().UTC()
	if err := controller.Pause(context.Background(), scopeBytes, "maintenance", now); err != nil {
		t.Fatal(err)
	}
	if err := controller.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, cleanup, err := configuredStockApply(&stockApplyConfiguration{Journal: path, Lineage: lineage, Identity: hex.EncodeToString(identityBytes[:]), Scope: hex.EncodeToString(scopeBytes[:])})
	if err != nil || runtime == nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := runtime.AdmitScopeWork(context.Background(), scopeBytes, now.Add(time.Second)); !errors.Is(err, brokerinput.ErrStockApplyPaused) {
		t.Fatal("journal pause did not veto", err)
	}
	otherScope := sha256.Sum256([]byte("other reviewed scope"))
	if err := runtime.AdmitScopeWork(context.Background(), otherScope, now.Add(time.Second)); err != nil {
		t.Fatal("foreign scope vetoed", err)
	}
	view, err := runtime.StockApplyView(context.Background())
	if err != nil || view.State != brokerinput.StockApplyStatePausedMaintenance || view.Reason != "operator_pause_active" || !view.Paused {
		t.Fatalf("view %+v %v", view, err)
	}
	for _, action := range view.Actions {
		if action.Action == "apply" && action.Enabled {
			t.Fatal("mutating action enabled in read-only view")
		}
	}
}

func TestStockApplyRecoversLateMountWithoutRebindingOrRestart(t *testing.T) {
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	original := filepath.Join(directory, "prior.sqlite")
	path := filepath.Join(directory, "mounted.sqlite")
	journal, err := brokerinput.InitializeStockApplyJournal(original)
	if err != nil {
		t.Fatal(err)
	}
	c := validStockApplyConfig(t, path)
	c.Lineage = journal.Lineage()
	owner, err := brokerinput.NewStockApplyController(journal, c.Identity)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	scope := sha256.Sum256([]byte("reviewed scope"))
	now := time.Now().UTC()
	if err := owner.Pause(ctx, scope, "paused before restart", now); err != nil {
		t.Fatal(err)
	}
	if err := owner.Close(); err != nil {
		t.Fatal(err)
	}
	runtime, cleanup, err := configuredStockApply(c)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if err := runtime.AdmitScopeWork(ctx, scope, now); !errors.Is(err, brokerinput.ErrStockApplyJournal) {
		t.Fatal("absent journal did not veto", err)
	}
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("reader created absent journal", err)
	}
	if err := os.Rename(original, path); err != nil {
		t.Fatal(err)
	}
	if err := runtime.AdmitScopeWork(ctx, scope, now); !errors.Is(err, brokerinput.ErrStockApplyPaused) {
		t.Fatal("failed to recover original durable veto after mount returned", err)
	}
	view, err := runtime.StockApplyView(ctx)
	if err != nil || !view.Paused {
		t.Fatal("late mount did not recover original pause", view, err)
	}
}
