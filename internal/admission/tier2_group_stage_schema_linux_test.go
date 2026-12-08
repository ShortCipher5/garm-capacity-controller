//go:build linux

package admission

import (
	"context"
	"errors"
	"testing"
)

func TestTier2DormantGroupSchemaIsExplicitAndRejectsSameNameReplacement(t *testing.T) {
	s := detectFixture(t)
	ctx := context.Background()
	if err := s.InitializeTier2DormantGroupStaging(ctx); !errors.Is(err, ErrDenied) {
		t.Fatalf("membership install without guided v1: %v", err)
	}
	if err := s.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	var before, after, count int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM sqlite_master WHERE name='onboarding_dormant_group_memberships'").Scan(&count); err != nil || count != 0 {
		t.Fatalf("ordinary guided install created group table: %d %v", count, err)
	}
	for i := 0; i < 2; i++ {
		if err := s.InitializeTier2DormantGroupStaging(ctx); err != nil {
			t.Fatalf("membership install %d: %v", i, err)
		}
	}
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&after); err != nil || before != after {
		t.Fatalf("ledger version moved: %d→%d %v", before, after, err)
	}
	if _, err := s.db.Exec(`DROP TRIGGER onboarding_dormant_group_memberships_immutable;
CREATE TRIGGER onboarding_dormant_group_memberships_immutable BEFORE UPDATE ON onboarding_dormant_group_memberships BEGIN SELECT 1; END`); err != nil {
		t.Fatal(err)
	}
	if err := s.InitializeTier2DormantGroupStaging(ctx); !errors.Is(err, ErrDenied) {
		t.Fatalf("replacement trigger accepted: %v", err)
	}
}
