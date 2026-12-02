package admission

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"fmt"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

func discoveryOriginHash(v string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(v))) }

func discoveryOriginMatches(c Connection, origin, scope, spki string) bool {
	return c.State == "approved" && ValidConnectionEndpoint(c.Endpoint) && ValidConnectionProject(c.Project) &&
		bindingFingerprint(spki) && spki == c.ServerKeySHA256 &&
		origin == discoveryOriginHash(c.Endpoint) && scope == discoveryOriginHash(c.Endpoint+"\x00"+c.Project)
}

func insertDiscoveryConnectionOrigin(ctx context.Context, tx *sql.Tx, reviewID, reviewRevision, profile string, c Connection, started, now time.Time, e incusapi.DiscoveryOriginProof) error {
	v, began, finished, ok := e.Facts(reviewID, profile, c.Revision)
	if !ok || c.ID != profile || began.Before(started) || finished.Before(began) || finished.After(now) ||
		!discoveryOriginMatches(c, v.OriginFingerprint(), v.ScopeFingerprint(), v.ServerKeyFingerprint()) {
		return ErrConflict
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO onboarding_review_connection_identity
(review_id,review_revision,connection_id,connection_revision,origin_sha256,scope_sha256,daemon_spki_sha256,identity_observed_at)
VALUES(?,?,?,?,?,?,?,?)`, reviewID, reviewRevision, profile, c.Revision, v.OriginFingerprint(), v.ScopeFingerprint(), v.ServerKeyFingerprint(), finished.Format(time.RFC3339Nano))
	return err
}

func checkDiscoveryConnectionOrigin(ctx context.Context, tx *sql.Tx, reviewID, reviewRevision, profile string, started, now time.Time) error {
	var savedRevision, connectionID, origin, scope, spki, stamp string
	var revision int64
	err := tx.QueryRowContext(ctx, `SELECT review_revision,connection_id,connection_revision,origin_sha256,scope_sha256,daemon_spki_sha256,identity_observed_at
FROM onboarding_review_connection_identity WHERE review_id=?`, reviewID).Scan(&savedRevision, &connectionID, &revision, &origin, &scope, &spki, &stamp)
	if err == sql.ErrNoRows {
		return nil // No backfill or inferred provenance; legacy enrollment remains disabled.
	}
	if err != nil {
		return err // Missing migration in a selected review build fails closed.
	}
	observed, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || observed.UTC().Format(time.RFC3339Nano) != stamp || observed.Before(started) || observed.After(now) || savedRevision != reviewRevision || connectionID != profile {
		return ErrConflict
	}
	var c Connection
	if err := readConnection(tx, connectionID, &c); err != nil {
		if err == ErrDenied {
			return ErrConflict
		}
		return err
	}
	if c.ID != profile || revision != c.Revision || !discoveryOriginMatches(c, origin, scope, spki) {
		return ErrConflict
	}
	return nil
}
