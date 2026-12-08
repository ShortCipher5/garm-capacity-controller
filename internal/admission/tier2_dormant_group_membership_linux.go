//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

const tier2DormantMembershipAudit = "onboarding_group_membership_staged_dormant"

// Tier2DormantGroupMembershipSchema is additive administrative history.
// Nothing in allocation, broker policy, reconciliation, routes or runtime
// reads this table as a source of authority.
const Tier2DormantGroupMembershipSchema = `
CREATE TABLE onboarding_dormant_group_memberships (
 link_request_id TEXT NOT NULL REFERENCES onboarding_dormant_pool_links(request_id),
 group_revision INTEGER NOT NULL CHECK(group_revision>=0),
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 payload BLOB NOT NULL CHECK(length(payload)<=16384),
 audit_sequence INTEGER NOT NULL UNIQUE REFERENCES audit(sequence),
 PRIMARY KEY(link_request_id,group_revision)
) STRICT;
CREATE TRIGGER onboarding_dormant_group_memberships_immutable BEFORE UPDATE ON onboarding_dormant_group_memberships
 BEGIN SELECT RAISE(ABORT,'dormant group membership immutable'); END;
CREATE TRIGGER onboarding_dormant_group_memberships_permanent BEFORE DELETE ON onboarding_dormant_group_memberships
 BEGIN SELECT RAISE(ABORT,'dormant group membership permanent'); END;
`

// Tier2DormantGroupMembershipRequest carries an exact original dormant link
// and the independently configured project. A trusted admin adapter obtains
// both from its fixed reviewed scope, never from the request body. The Link
// describes one pool, not all pools which happen to belong to a repository.
// ExpectedGroupRevision is the freshly approved revision of that same group,
// which may be later than the historical link's original review revision.
type Tier2DormantGroupMembershipRequest struct {
	Link                  Tier2DormantPoolLinkRequest
	ExpectedProject       string
	ExpectedGroupRevision int64
}

// Tier2DormantGroupMembership is historical staged intent, never published
// membership or a pool activation. It cannot be consumed by placement.
type Tier2DormantGroupMembership struct {
	Request         Tier2DormantGroupMembershipRequest
	StockObservedAt time.Time
	RecordedAt      time.Time
	AuditSequence   int64
}

func tier2MembershipRequestHash(in Tier2DormantGroupMembershipRequest) string {
	b, _ := json.Marshal(in)
	return evidenceDigest(append([]byte("tier2-dormant-group-membership-request/v1\x00"), b...))
}

func validTier2Membership(in Tier2DormantGroupMembershipRequest) bool {
	return validTier2LinkRequest(in.Link) && ValidConnectionProject(in.ExpectedProject) &&
		in.ExpectedGroupRevision >= in.Link.GroupPolicyRevision && in.ExpectedGroupRevision < 9007199254740991
}

func readTier2DormantGroupMembership(ctx context.Context, tx *sql.Tx, in Tier2DormantGroupMembershipRequest) (Tier2DormantGroupMembership, bool, error) {
	var out Tier2DormantGroupMembership
	var requestHash, payloadHash, payload string
	var seq int64
	err := tx.QueryRowContext(ctx, `SELECT request_hash,payload_hash,CAST(payload AS TEXT),audit_sequence
 FROM onboarding_dormant_group_memberships WHERE link_request_id=? AND group_revision=?`, in.Link.RequestID, in.ExpectedGroupRevision).Scan(&requestHash, &payloadHash, &payload, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	if err != nil || len(payload) > 16384 || requestHash != tier2MembershipRequestHash(in) ||
		payloadHash != evidenceDigest([]byte(payload)) || !nativeAuditMatches(tx, seq, tier2DormantMembershipAudit, payloadHash) ||
		json.Unmarshal([]byte(payload), &out) != nil || out.Request != in || out.StockObservedAt.IsZero() || out.RecordedAt.Before(out.StockObservedAt) || out.AuditSequence != 0 {
		return Tier2DormantGroupMembership{}, false, ErrTier2LinkConflict
	}
	canonical, err := json.Marshal(out)
	if err != nil || !bytes.Equal(canonical, []byte(payload)) {
		return Tier2DormantGroupMembership{}, false, ErrTier2LinkConflict
	}
	original, found, err := readTier2DormantPoolLink(ctx, tx, in.Link)
	if err != nil || !found || out.RecordedAt.Before(original.RecordedAt) || !out.StockObservedAt.After(original.StockObservedAt) || seq <= original.AuditSequence {
		return Tier2DormantGroupMembership{}, false, ErrTier2LinkConflict
	}
	out.AuditSequence = seq
	return out, true, nil
}

// LookupTier2DormantGroupMembership is read-only lost-ACK recovery. Exact
// original identity is required; an ID alone cannot recover a receipt, and
// successful lookup says nothing about current enrollment or group policy.
func (s *SQLiteStore) LookupTier2DormantGroupMembership(ctx context.Context, in Tier2DormantGroupMembershipRequest) (Tier2DormantGroupMembership, bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() || !validTier2Membership(in) {
		return Tier2DormantGroupMembership{}, false, ErrTier2LinkManual
	}
	var out Tier2DormantGroupMembership
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		out, found, err = readTier2DormantGroupMembership(ctx, tx, in)
		return err
	})
	return out, found, err
}

// StageTier2DormantGroupMembership verifies the original dormant link and
// atomically records the separately approved group intent plus audit. Only
// the trusted service that acquired fresh matching stock pins may call it;
// stockAt describes that observation and never bypasses local revalidation.
// It deliberately does not edit runtime BrokerPolicy, Config, or pool routes.
func (s *SQLiteStore) StageTier2DormantGroupMembership(ctx context.Context, in Tier2DormantGroupMembershipRequest, stockAt time.Time) (Tier2DormantGroupMembership, error) {
	var out Tier2DormantGroupMembership
	if s == nil || ctx == nil || ctx.Err() != nil || s.ActiveTier1WriterBound() || !validTier2Membership(in) {
		return out, ErrTier2LinkManual
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		prior, found, err := readTier2DormantGroupMembership(ctx, tx, in)
		if err != nil || found {
			out = prior
			return err
		}
		if !tier2LinkStockFresh(s.now(), stockAt) {
			return ErrTier2LinkManual
		}
		original, found, err := readTier2DormantPoolLink(ctx, tx, in.Link)
		if err != nil || !found {
			return ErrTier2LinkConflict
		}
		if !stockAt.After(original.StockObservedAt) {
			return ErrTier2LinkManual
		}
		e, err := LookupTier2LinkEnrollment(ctx, tx, in.Link.Enrollment.HostID)
		if err != nil || e != in.Link.Enrollment {
			return ErrTier2LinkConflict
		}
		var connection Connection
		if err := readConnection(tx, e.ConnectionID, &connection); err != nil || connection.State != "approved" ||
			connection.Project != in.ExpectedProject || connection.Revision != e.ConnectionRevision ||
			connection.ServerKeySHA256 != e.DaemonSPKISHA256 {
			return ErrTier2LinkConflict
		}
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		host, known := cfg.Hosts[e.HostID]
		if !known || host.Mode != "disabled" {
			return ErrTier2LinkManual
		}
		reviewed := in.Link
		reviewed.GroupPolicyRevision = in.ExpectedGroupRevision
		if _, err := tier2LinkGroup(tx, reviewed); err != nil {
			return err
		}

		now := s.now().UTC()
		if now.Before(original.RecordedAt) || !tier2LinkStockFresh(now, stockAt) || ctx.Err() != nil {
			return ErrTier2LinkManual
		}
		out = Tier2DormantGroupMembership{Request: in, StockObservedAt: stockAt.UTC(), RecordedAt: now}
		payload, err := json.Marshal(out)
		if err != nil || len(payload) > 16384 {
			return ErrTier2LinkManual
		}
		digest := evidenceDigest(payload)
		if err := sqliteAudit(tx, tier2DormantMembershipAudit, digest, now); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT last_insert_rowid()").Scan(&out.AuditSequence); err != nil || out.AuditSequence <= original.AuditSequence {
			return ErrTier2LinkManual
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO onboarding_dormant_group_memberships (link_request_id,group_revision,request_hash,
 payload_hash,payload,audit_sequence) VALUES(?,?,?,?,?,?)`, in.Link.RequestID, in.ExpectedGroupRevision, tier2MembershipRequestHash(in), digest, payload, out.AuditSequence); err != nil {
			return err
		}
		if ctx.Err() != nil || !tier2LinkStockFresh(s.now(), stockAt) {
			return ErrTier2LinkManual
		}
		return nil
	})
	if err != nil {
		return Tier2DormantGroupMembership{}, err
	}
	return out, nil
}
