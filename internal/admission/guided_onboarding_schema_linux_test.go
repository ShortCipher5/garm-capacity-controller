//go:build linux

package admission

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func TestGuidedOnboardingSchemaIsExplicitJournaledAndNotTier1Activation(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	if ready, err := s.GuidedOnboardingSchemaInstalled(ctx); err != nil || ready {
		t.Fatalf("plain store issued guided schema authority: %v, %v", ready, err)
	}
	for i := 0; i < 2; i++ {
		if err := s.InitializeGuidedOnboarding(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if ready, err := s.GuidedOnboardingSchemaInstalled(ctx); err != nil || !ready {
		t.Fatalf("exact guided schema not installed: %v, %v", ready, err)
	}
	var version, records int
	if err := s.db.QueryRow("PRAGMA user_version").Scan(&version); err != nil || version != sqliteCurrentVersion ||
		s.ActiveTier1WriterBound() {
		t.Fatalf("guided schema changed active writer boundary: %d, %v", version, err)
	}
	if err := s.db.QueryRow("SELECT count(*) FROM onboarding_connection_enrollments").Scan(&records); err != nil || records != 0 {
		t.Fatalf("migration created enrollment facts: %d, %v", records, err)
	}
	if _, err := s.db.Exec("UPDATE onboarding_guided_schema SET sha256=?", strings.Repeat("0", 64)); err != nil {
		t.Fatal(err)
	}
	if ready, err := s.GuidedOnboardingSchemaInstalled(ctx); ready || !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted unknown migration hash: %v, %v", ready, err)
	}
	_, digest := guidedOnboardingSchema()
	if _, err := s.db.Exec("UPDATE onboarding_guided_schema SET sha256=?", digest); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec("DROP TRIGGER onboarding_dormant_pool_links_permanent"); err != nil {
		t.Fatal(err)
	}
	if ready, err := s.GuidedOnboardingSchemaInstalled(ctx); ready || !errors.Is(err, ErrDenied) {
		t.Fatalf("accepted partial migration: %v, %v", ready, err)
	}
}
