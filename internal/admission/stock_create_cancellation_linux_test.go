//go:build linux

package admission

import (
	"strings"
	"testing"
	"time"
)

func TestClassifyOfflineStockCreateRefusesCancellationWithoutPlan(t *testing.T) {
	s := placementFixture(t)
	// This case tests the cancellation tombstone, not the missing v2 journal guard.
	if err := s.PrepareOfflineStockCreateHandleJournal(t.Context()); err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("8", 64)
	req := Request{Key: key, Pool: "app", Host: "a", Resources: Resources{CPU: 1000, RAM: 1024, Runners: 1}}
	if _, err := s.db.Exec(`INSERT INTO reservations(request_key,pool,host,cpu,ram,disk,runners,state,created_at,accounting_version)
VALUES(?,?,?,?,?,?,?,? ,?,27)`, req.Key, req.Pool, req.Host, req.Resources.CPU, req.Resources.RAM, req.Resources.Disk, req.Resources.Runners,
		"creating", s.now().UTC().Format(time.RFC3339Nano)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CancelUndispatched(t.Context(), req); err != nil {
		t.Fatal(err)
	}
	got, record, err := s.ClassifyOfflineProtectedStockCreate(t.Context(), key, stockAuthority(), stockDigest())
	if err != nil || got != OfflineStockCreateConflicting || record.Handle.String() != "" {
		t.Fatalf("cancellation-only lineage became first attempt: %v %+v %v", got, record, err)
	}
}
