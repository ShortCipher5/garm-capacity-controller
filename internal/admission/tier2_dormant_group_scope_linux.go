//go:build linux

package admission

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
)

// Tier2DormantGroupScope is fixed trusted server configuration, never
// incoming JSON. Endpoints are compared against immutable enrollment
// origin/scope digests rather than current connection status.
type Tier2DormantGroupScope struct {
	Actor, HostID, ConnectionID, GroupID                           string
	RegistrationID, StageID, RepositoryID, PoolID                  string
	ProviderName, ForgeEndpoint, ExpectedEndpoint, ExpectedProject string
}

func (f Tier2DormantGroupScope) valid() bool {
	return validAdminText(f.Actor, 128) && validHostID(f.HostID) && ValidOnboardingProfileID(f.ConnectionID) &&
		routeUUID(f.GroupID) && routeUUID(f.RegistrationID) && routeUUID(f.StageID) && f.RegistrationID != f.StageID &&
		routeUUID(f.RepositoryID) && routeUUID(f.PoolID) && f.RepositoryID != f.PoolID &&
		bindingName(f.ProviderName) && validAdminText(f.ForgeEndpoint, 128) &&
		ValidConnectionEndpoint(f.ExpectedEndpoint) && ValidConnectionProject(f.ExpectedProject)
}

func (f Tier2DormantGroupScope) matches(in Tier2DormantPoolLinkRequest) bool {
	p, e := in.Stock, in.Enrollment
	return in.Actor == f.Actor && in.GroupID == f.GroupID && e.HostID == f.HostID && e.ConnectionID == f.ConnectionID &&
		e.OriginSHA256 == discoveryOriginHash(f.ExpectedEndpoint) && e.ScopeSHA256 == discoveryOriginHash(f.ExpectedEndpoint+"\x00"+f.ExpectedProject) &&
		p.RegistrationID == f.RegistrationID && p.StageID == f.StageID && p.RepositoryID == f.RepositoryID &&
		p.PoolID == f.PoolID && p.ProviderName == f.ProviderName && p.ForgeEndpoint == f.ForgeEndpoint
}

func resolveTier2DormantGroupOriginal(ctx context.Context, tx *sql.Tx, f Tier2DormantGroupScope) (Tier2DormantPoolLink, bool, error) {
	var none Tier2DormantPoolLink
	var id, payload string
	err := tx.QueryRowContext(ctx, `SELECT request_id,CAST(payload AS TEXT)
 FROM onboarding_dormant_pool_links WHERE pool_id=?`, f.PoolID).Scan(&id, &payload)
	if errors.Is(err, sql.ErrNoRows) {
		return none, false, nil
	}
	if err != nil {
		return none, false, err
	}
	// pool_id is unique. The selected payload is only a candidate; verify
	// using the existing exact audit/hash-bound reader before returning it.
	var candidate Tier2DormantPoolLink
	if len(payload) > 16384 || json.Unmarshal([]byte(payload), &candidate) != nil || candidate.Request.RequestID != id ||
		!validTier2LinkRequest(candidate.Request) || !f.matches(candidate.Request) {
		return none, false, ErrTier2LinkConflict
	}
	valid, found, err := readTier2DormantPoolLink(ctx, tx, candidate.Request)
	if err != nil || !found {
		return none, false, ErrTier2LinkConflict
	}
	// The immutable historical enrollment (possibly revoked) corroborates the
	// linked host and connection. Never infer current enrollment authority.
	e := valid.Request.Enrollment
	var document []byte
	err = tx.QueryRowContext(ctx, `SELECT document FROM onboarding_connection_enrollments
 WHERE id=? AND host_id=? AND review_id=? AND connection_id=? AND connection_revision=?
 AND origin_sha256=? AND scope_sha256=? AND daemon_spki_sha256=?`, e.ID, e.HostID, e.ReviewID, e.ConnectionID, e.ConnectionRevision,
		e.OriginSHA256, e.ScopeSHA256, e.DaemonSPKISHA256).Scan(&document)
	var enrollment ConnectedHostEnrollment
	if err != nil || len(document) > 16384 || json.Unmarshal(document, &enrollment) != nil ||
		enrollment.withID().ID != e.ID || enrollment.ConnectorRole != "stock-observer" || enrollmentLinkRef(enrollment) != e {
		return none, false, ErrTier2LinkConflict
	}
	return valid, true, nil
}

func enrollmentLinkRef(e ConnectedHostEnrollment) Tier2LinkEnrollmentRef {
	return Tier2LinkEnrollmentRef{
		ID: e.ID, HostID: e.HostID, ReviewID: e.ReviewID, ReviewRevision: e.ReviewRevision,
		ConnectionID: e.ConnectionID, ConnectionRevision: e.ConnectionRevision, OriginSHA256: e.OriginSHA256,
		ScopeSHA256: e.ScopeSHA256, DaemonSPKISHA256: e.DaemonSPKISHA256,
	}
}

// ResolveTier2DormantGroupOriginal reads one exact original disabled link
// from the local ledger. No source I/O or current policy authority is granted.
func (s *SQLiteStore) ResolveTier2DormantGroupOriginal(ctx context.Context, f Tier2DormantGroupScope) (Tier2DormantPoolLink, bool, error) {
	var out Tier2DormantPoolLink
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() || !f.valid() {
		return out, false, ErrTier2LinkManual
	}
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		out, found, err = resolveTier2DormantGroupOriginal(ctx, tx, f)
		return err
	})
	return out, found, err
}

// ResolveTier2DormantGroupHistory recovers a unique exact staged revision.
// With multiple historical revisions, use an already authenticated exact
// request and LookupTier2DormantGroupMembership; no latest-row guess.
func (s *SQLiteStore) ResolveTier2DormantGroupHistory(ctx context.Context, f Tier2DormantGroupScope) (Tier2DormantGroupMembership, bool, error) {
	var out Tier2DormantGroupMembership
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() || !f.valid() {
		return out, false, ErrTier2LinkManual
	}
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		original, exists, err := resolveTier2DormantGroupOriginal(ctx, tx, f)
		if err != nil || !exists {
			return err
		}
		rows, err := tx.QueryContext(ctx, `SELECT group_revision FROM onboarding_dormant_group_memberships
 WHERE link_request_id=? LIMIT 2`, original.Request.RequestID)
		if err != nil {
			return err
		}
		defer rows.Close()
		var revision int64
		if !rows.Next() {
			return rows.Err()
		}
		if err = rows.Scan(&revision); err != nil {
			return err
		}
		if rows.Next() {
			return ErrTier2LinkConflict
		}
		if err = rows.Err(); err != nil {
			return err
		}
		if err = rows.Close(); err != nil {
			return err
		}
		in := Tier2DormantGroupMembershipRequest{Link: original.Request, ExpectedProject: f.ExpectedProject, ExpectedGroupRevision: revision}
		if !validTier2Membership(in) {
			return ErrTier2LinkConflict
		}
		out, found, err = readTier2DormantGroupMembership(ctx, tx, in)
		if err == nil && !found {
			return ErrTier2LinkConflict
		}
		return err
	})
	return out, found, err
}
