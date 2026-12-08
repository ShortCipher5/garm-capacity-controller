//go:build linux

package admission

import (
	"context"
	"database/sql"
)

// Tier2StockStageTargetPin is supplied by protected startup configuration.
// It binds stages to the disabled host shown in Add Server, not to request JSON.
type Tier2StockStageTargetPin struct {
	HostID, CredentialRef, Endpoint, Project, StoragePool, DaemonSPKISHA256 string
}

func (p Tier2StockStageTargetPin) Valid() bool {
	return validHostID(p.HostID) && ValidOnboardingProfileID(p.CredentialRef) &&
		ValidConnectionEndpoint(p.Endpoint) && ValidConnectionProject(p.Project) && ValidConnectionProject(p.StoragePool) &&
		(p.DaemonSPKISHA256 == "" || bindingFingerprint(p.DaemonSPKISHA256))
}

// Tier2StockStageEnrollment obtains one consistent host, connection and
// enrollment snapshot. A later policy change never permits placement through
// the separately authorized stock stager; recheck on each management review.
func (s *SQLiteStore) Tier2StockStageEnrollment(ctx context.Context, p Tier2StockStageTargetPin) (Tier2LinkEnrollmentRef, error) {
	var ref Tier2LinkEnrollmentRef
	if s == nil || ctx == nil || ctx.Err() != nil || !p.Valid() {
		return ref, ErrTier2LinkManual
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		ref, err = tier2StockStageEnrollmentTx(ctx, tx, p)
		return err
	})
	if err != nil {
		return Tier2LinkEnrollmentRef{}, err
	}
	return ref, nil
}

func tier2StockStageEnrollmentTx(ctx context.Context, tx *sql.Tx, p Tier2StockStageTargetPin) (Tier2LinkEnrollmentRef, error) {
	e, err := readActiveConnectedHostEnrollmentTx(ctx, tx, p.HostID)
	if err != nil || e.StoragePool != p.StoragePool ||
		(p.DaemonSPKISHA256 != "" && e.DaemonSPKISHA256 != p.DaemonSPKISHA256) {
		return Tier2LinkEnrollmentRef{}, ErrTier2LinkConflict
	}
	var conn Connection
	if err := readConnection(tx, e.ConnectionID, &conn); err != nil ||
		conn.State != "approved" || conn.Revision != e.ConnectionRevision ||
		conn.CredentialRef != p.CredentialRef || conn.Endpoint != p.Endpoint || conn.Project != p.Project {
		return Tier2LinkEnrollmentRef{}, ErrTier2LinkConflict
	}
	config, _, _, _, err := sqliteMetadata(tx)
	if err != nil {
		return Tier2LinkEnrollmentRef{}, err
	}
	h, ok := config.Hosts[p.HostID]
	if !ok || h.Mode != "disabled" {
		return Tier2LinkEnrollmentRef{}, ErrTier2LinkManual
	}
	return Tier2LinkEnrollmentRef{
		ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
		ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision, OriginSHA256: e.OriginSHA256,
		ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
	}, nil
}
