package admission

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestGroupPolicyPersistsAcrossBackupRestore(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	want := BrokerPolicy{
		Repositories: []BrokerRepositoryPolicy{},
		Groups: []ServerGroup{{
			ID: "33333333-3333-4333-8333-333333333333", Name: "Builders",
			Hosts: []string{"a", "b"}, Repositories: []string{}, Pools: []string{},
			Limit: Resources{CPU: 1000, RAM: 2048, Runners: 1},
		}},
	}
	if err := s.ReplaceBrokerPolicy(ctx, want); err != nil {
		t.Fatal(err)
	}
	want.Revision++
	backup := filepath.Join(sqliteBackupDir(t), "backup.db")
	dest := filepath.Join(sqliteBackupDir(t), "restored.db")
	if err := s.BackupSQLite(ctx, backup); err != nil {
		t.Fatal(err)
	}
	if err := RestoreSQLite(ctx, backup, dest); err != nil {
		t.Fatal(err)
	}
	restored, err := OpenSQLite(dest, Config{})
	if err != nil {
		t.Fatal(err)
	}
	defer restored.Close()
	got, err := restored.BrokerPolicy(ctx)
	if err != nil || !reflect.DeepEqual(got, want) || sqliteSnapshot(t, restored).Ready {
		t.Fatalf("restored policy or readiness changed: %+v %v", got, err)
	}
}

func TestUnusableGroupPolicyCannotBeReopenedOrPublishedAsBackup(t *testing.T) {
	// A referenced pool cannot silently lose its group membership on recovery.
	// These are disposable files; verify both the live-handle export and reopen.
	for _, tc := range []struct{ name, query string }{
		{"missing document", "DELETE FROM broker_group_policy WHERE id=1"},
		{"null policy", "UPDATE broker_group_policy SET document=CAST('null' AS BLOB) WHERE id=1"},
		{"invalid membership", "UPDATE broker_group_policy SET document=CAST('[{}]' AS BLOB) WHERE id=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := sqliteFixtureStore(t, fixture(time.Now()), true)
			if _, err := s.db.Exec(tc.query); err != nil {
				t.Fatal(err)
			}
			dest := filepath.Join(sqliteBackupDir(t), "bad.db")
			if err := s.BackupSQLite(t.Context(), dest); err == nil {
				t.Error("published invalid policy backup")
			}
			if _, err := os.Stat(dest); !errors.Is(err, os.ErrNotExist) {
				t.Errorf("bad backup destination exists: %v", err)
			}
			path := s.path
			if err := s.Close(); err != nil {
				t.Fatal(err)
			}
			if reopened, err := OpenSQLite(path, Config{}); err == nil {
				reopened.Close()
				t.Fatal("reopened unusable group policy")
			}
		})
	}
}

func TestPlacementPolicyLegacyEdits(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	p, err := s.BrokerPolicy(ctx)
	if err != nil || p.Placement != "" {
		t.Fatal(p, err)
	}
	p.Placement = "unknown"
	if !errors.Is(s.ReplaceBrokerPolicy(ctx, p), ErrDenied) {
		t.Fatal("invalid strategy accepted")
	}
	for _, step := range []struct{ edit, want string }{
		{PlacementPreserveSoleFits, PlacementPreserveSoleFits},
		{"", PlacementPreserveSoleFits},
		{PlacementDefault, PlacementDefault},
	} {
		p.Placement = step.edit
		if err = s.ReplaceBrokerPolicy(ctx, p); err != nil {
			t.Fatal(err)
		}
		p, err = s.BrokerPolicy(ctx)
		if err != nil || p.Placement != step.want {
			t.Fatal(p, err)
		}
	}
}
