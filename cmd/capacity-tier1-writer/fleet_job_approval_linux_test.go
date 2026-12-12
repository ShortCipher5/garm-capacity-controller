//go:build linux

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestFleetJobIndependentApproval(t *testing.T) {
	base := fixtureGuardedDirServeConfig()
	a := base.GuardedDir[0].Route.Allocation
	approval := fleetJobApproval{PoolID: a.GARMPoolID, Repository: demandobserver.CIHealthRepositoryPin{GarmID: a.RepositoryID, GitHubID: 101}, GitHubURL: "https://github.example/team/first", Rollout: *base.GuardedDirRollout}
	d := &writerFleetDashboardConfig{EnrollmentDir: t.TempDir(), EnrollmentApprovalsFile: filepath.Join(t.TempDir(), "approved.json")}
	write := func(path string, list ...fleetJobApproval) {
		t.Helper()
		raw, err := json.Marshal(list)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(d.EnrollmentApprovalsFile, approval)
	if _, err := loadFleetJobApprovals(d); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal([]fleetJobApproval{approval})
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"pool_id", "Pool_id"} {
		changed := bytes.Replace(raw, []byte(`"pool_id":`), []byte(`"`+key+`":"ignored","pool_id":`), 1)
		if err := os.WriteFile(d.EnrollmentApprovalsFile, changed, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadFleetJobApprovals(d); err == nil {
			t.Fatal("ambiguous approval accepted", key)
		}
	}
	for name, mutate := range map[string]func(*fleetJobApproval){
		"same pool": func(b *fleetJobApproval) { b.PoolID = approval.PoolID },
		"numeric collision": func(b *fleetJobApproval) {
			b.Repository.GarmID = "second"
			b.GitHubURL = "https://github.example/team/second"
		},
		"pin disagreement": func(b *fleetJobApproval) { b.Repository.GitHubID++ },
		"locator changed":  func(b *fleetJobApproval) { b.GitHubURL = "https://github.example/team/second" },
		"shared workflows": func(b *fleetJobApproval) { b.Rollout.AllowArbitrarySharedWorkflows = true },
		"observation only": func(b *fleetJobApproval) { b.Rollout.Mode = tier1writer.GuardedDirModeObservationOnly },
	} {
		t.Run(name, func(t *testing.T) {
			second := approval
			second.PoolID = "another"
			mutate(&second)
			write(d.EnrollmentApprovalsFile, approval, second)
			if _, err := loadFleetJobApprovals(d); err == nil {
				t.Fatal("ambiguous or unauthorized approval accepted")
			}
		})
	}
	d.EnrollmentApprovalsFile = filepath.Join(d.EnrollmentDir, "approval.json")
	write(d.EnrollmentApprovalsFile, approval)
	if _, err := loadFleetJobApprovals(d); err == nil {
		t.Fatal("staging directory supplied rollout approval")
	}
}

func TestFleetEnrollmentDirectoryRejectsAmbiguousInputs(t *testing.T) {
	d := &writerFleetDashboardConfig{EnrollmentDir: t.TempDir()}
	if err := os.Chmod(d.EnrollmentDir, 0700); err != nil {
		t.Fatal(err)
	}
	if got, err := loadFleetEnrollmentBundles(d); err != nil || len(got) != 0 {
		t.Fatal("empty staging", err)
	}
	f := filepath.Join(d.EnrollmentDir, "one.json")
	for _, raw := range []string{"{", `{"id":"x","unexpected":true}`, `{"id":"x","id":"x","inventory":{}}`, `{"id":"x","Inventory":{}}`, `{"id":"x"}`} {
		if err := os.WriteFile(f, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadFleetEnrollmentBundles(d); err == nil {
			t.Fatal("accepted invalid input", raw)
		}
	}
	for _, name := range []string{"one.json", "two.json"} {
		if err := os.WriteFile(filepath.Join(d.EnrollmentDir, name), []byte(`{"id":"x","inventory":{"host":"demo"}}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadFleetEnrollmentBundles(d); err == nil {
		t.Fatal("duplicate bundle id")
	}
	if err := os.Remove(f); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d.EnrollmentDir, 0755); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFleetEnrollmentBundles(d); err == nil {
		t.Fatal("accepted public staging directory")
	}
}
