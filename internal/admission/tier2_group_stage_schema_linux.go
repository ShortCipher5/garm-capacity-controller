//go:build linux

package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"strings"
)

const tier2DormantGroupMarkerDDL = `CREATE TABLE onboarding_dormant_group_schema (
 id INTEGER PRIMARY KEY CHECK(id=1),
 version INTEGER NOT NULL CHECK(version=1),
 sha256 TEXT NOT NULL CHECK(length(sha256)=64)
 ) STRICT`

// InitializeTier2DormantGroupStaging installs only an additive administrative
// journal, after ordinary guided onboarding. It never modifies the guided v1
// seal, the Tier 1 user_version, or active routing/policy.
func (s *SQLiteStore) InitializeTier2DormantGroupStaging(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() {
		return ErrDenied
	}
	_, guidedDigest := guidedOnboardingSchema()
	raw := sha256.Sum256([]byte(Tier2DormantGroupMembershipSchema))
	digest := hex.EncodeToString(raw[:])
	return s.transaction(ctx, func(tx *sql.Tx) error {
		if ready, err := guidedOnboardingState(ctx, tx, guidedDigest); err != nil || !ready {
			return ErrDenied
		}
		var objects int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM sqlite_master WHERE name IN
 ('onboarding_dormant_group_schema','onboarding_dormant_group_memberships',
 'onboarding_dormant_group_memberships_immutable','onboarding_dormant_group_memberships_permanent')`).Scan(&objects); err != nil {
			return err
		}
		switch objects {
		case 4:
			return checkTier2DormantGroupSchema(ctx, tx, digest)
		case 0:
			if _, err := tx.ExecContext(ctx, Tier2DormantGroupMembershipSchema); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, tier2DormantGroupMarkerDDL); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO onboarding_dormant_group_schema VALUES(1,1,?)", digest); err != nil {
				return err
			}
			return checkTier2DormantGroupSchema(ctx, tx, digest)
		default:
			return ErrDenied
		}
	})
}

func checkTier2DormantGroupSchema(ctx context.Context, tx *sql.Tx, digest string) error {
	var observed string
	if err := tx.QueryRowContext(ctx, "SELECT sha256 FROM onboarding_dormant_group_schema WHERE id=1 AND version=1").Scan(&observed); err != nil || observed != digest {
		return ErrDenied
	}
	// SQLite stores these snippets without the final semicolon. Match each
	// expected complete CREATE statement, not just the object's name.
	trimmed := strings.TrimSpace(Tier2DormantGroupMembershipSchema)
	parts := strings.Split(trimmed, ";\nCREATE TRIGGER ")
	if len(parts) != 3 {
		return ErrDenied
	}
	want := map[string]string{
		"onboarding_dormant_group_schema":                tier2DormantGroupMarkerDDL,
		"onboarding_dormant_group_memberships":           parts[0],
		"onboarding_dormant_group_memberships_immutable": "CREATE TRIGGER " + parts[1],
		"onboarding_dormant_group_memberships_permanent": "CREATE TRIGGER " + strings.TrimSuffix(parts[2], ";"),
	}
	for name, ddl := range want {
		var actual string
		if err := tx.QueryRowContext(ctx, "SELECT sql FROM sqlite_master WHERE name=?", name).Scan(&actual); err != nil || actual != ddl {
			return ErrDenied
		}
	}
	return nil
}
