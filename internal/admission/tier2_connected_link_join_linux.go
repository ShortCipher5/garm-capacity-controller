//go:build linux

package admission

import (
	"context"
	"database/sql"
)

// LookupTier2LinkEnrollment is a local reader for the linkage writer's
// existing transaction, not an enrollment request or a qualification permit.
func LookupTier2LinkEnrollment(ctx context.Context, tx *sql.Tx, hostID string) (Tier2LinkEnrollmentRef, error) {
	if ctx == nil || ctx.Err() != nil || tx == nil || !validHostID(hostID) {
		return Tier2LinkEnrollmentRef{}, ErrTier2LinkManual
	}
	e, err := readActiveConnectedHostEnrollmentTx(ctx, tx, hostID)
	if err != nil {
		return Tier2LinkEnrollmentRef{}, err
	}
	return Tier2LinkEnrollmentRef{
		ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
		ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision, OriginSHA256: e.OriginSHA256,
		ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
	}, nil
}

var _ Tier2LinkEnrollmentLookup = LookupTier2LinkEnrollment

// CheckTier2DormantPoolLinkReview validates only the trusted, local part of a
// linkage review. expectedProject must be the installed policy value, never
// a caller's proposed project. The stock read and the linkage write are
// separate gates; the writer must repeat the local check in its own snapshot.
func (s *SQLiteStore) CheckTier2DormantPoolLinkReview(ctx context.Context, in Tier2DormantPoolLinkRequest, expectedProject string) (bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !ValidConnectionProject(expectedProject) || !routeUUID(in.GroupID) ||
		in.GroupPolicyRevision < 0 || !routeUUID(in.Stock.RepositoryID) || !routeUUID(in.Stock.PoolID) || !validHostID(in.Enrollment.HostID) {
		return false, ErrTier2LinkManual
	}
	var needsPolicyReview bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		enrolled, err := LookupTier2LinkEnrollment(ctx, tx, in.Enrollment.HostID)
		if err != nil || enrolled != in.Enrollment {
			return ErrTier2LinkConflict
		}
		var c Connection
		if err := readConnection(tx, enrolled.ConnectionID, &c); err != nil || c.Project != expectedProject {
			return ErrTier2LinkConflict
		}
		config, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		host, known := config.Hosts[enrolled.HostID]
		if !known || (host.Mode != "disabled" && host.Mode != "draining") {
			return ErrTier2LinkManual
		}
		needsPolicyReview, err = tier2LinkGroup(tx, in)
		return err
	})
	if err != nil {
		return false, err
	}
	return needsPolicyReview, nil
}
