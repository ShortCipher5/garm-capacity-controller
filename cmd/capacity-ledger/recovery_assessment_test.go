package main

import (
	"context"
	"encoding/json"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestAssessRecoveryCLI(t *testing.T) {
	path, store := fixture(t)
	if _, err := store.Admit(context.Background(), request("pending")); err != nil {
		t.Fatal(err)
	}
	code, out, diagnostic := invoke(context.Background(), "assess-recovery", "--source", path, "--limit", "1")
	var report admission.RecoveryAssessment
	if code != 0 || diagnostic != "" || json.Unmarshal([]byte(out), &report) != nil || report.ResumeAuthorized || len(report.Entries) != 1 {
		t.Fatalf("assessment %d %q %q", code, out, diagnostic)
	}
	for _, extra := range []string{"--resume", "--repair", "--old-writers-fenced"} {
		if code, _, _ := invoke(context.Background(), "assess-recovery", "--source", path, extra); code != 2 {
			t.Fatal("unexpected mutation/authority flag accepted")
		}
	}
}

func TestAssessRecoveryCLIDisabledTier1Only(t *testing.T) {
	ctx := t.Context()
	dir := privateDir(t)
	path, identity := filepath.Join(dir, "writer.db"), filepath.Join(dir, "writer.id")
	budget := admission.Resources{CPU: 8000, RAM: 16384, Runners: 8}
	cfg := admission.Config{Global: budget, MaxObservationAge: time.Hour,
		Hosts: map[string]admission.Host{"host": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"host"}}}}
	if err := admission.InitializeActiveTier1SQLite(ctx, path, identity, cfg); err != nil {
		t.Fatal(err)
	}
	s, err := admission.OpenActiveTier1UnactivatedSQLite(ctx, path, identity)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	fence, err := s.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteReconciliation(ctx, fence, inventory()); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"first", "second"} {
		if _, err := s.Admit(ctx, request(key)); err != nil {
			t.Fatal(err)
		}
	}
	if code, out, _ := invoke(ctx, "assess-recovery", "--source", path); code != 1 || out != "" {
		t.Fatal("accepted active v33")
	}
	archive, restored := filepath.Join(dir, "archive.db"), filepath.Join(dir, "restored.db")
	if code, _, diag := invoke(ctx, "backup", "--source", path, "--destination", archive); code != 0 {
		t.Fatal(diag)
	}
	if code, _, diag := invoke(ctx, "restore", "--source", archive, "--destination", restored, "--old-writers-fenced"); code != 0 {
		t.Fatal(diag)
	}
	for source, kind := range map[string]string{archive: "archive", restored: "restored"} {
		after := ""
		for _, key := range []string{"first", "second"} {
			code, out, diag := invoke(ctx, "assess-recovery", "--source", source, "--limit", "1", "--after", after)
			var report admission.RecoveryAssessment
			if code != 0 || diag != "" || json.Unmarshal([]byte(out), &report) != nil ||
				report.ResumeAuthorized || report.ArtifactKind != kind || report.GlobalAllocated == nil || report.GlobalAllocated.Runners != 2 ||
				len(report.Entries) != 1 || report.Entries[0].RequestKey != key || !report.Entries[0].LedgerCharged {
				t.Fatalf("unsafe %s page: %d %q %q", kind, code, out, diag)
			}
			after = report.NextAfter
		}
		if after != "" {
			t.Fatal("unexpected additional page")
		}
	}
}
