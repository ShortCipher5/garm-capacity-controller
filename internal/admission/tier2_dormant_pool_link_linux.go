//go:build linux

package admission

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

var (
	ErrTier2LinkConflict = errors.New("dormant pool link conflicts with the reviewed or existing identity")
	ErrTier2LinkManual   = errors.New("exact disabled-pool linkage is unavailable; use the separately reviewed manual path")
)

const tier2DormantPoolLinkAudit = "onboarding_dormant_pool_linked"

// Tier2DormantPoolLinkSchema is an additive component of the onboarding
// migration. This fragment does not assign a number, seed records, or alter
// broker policy, admission routes or configured resources.
const Tier2DormantPoolLinkSchema = `
CREATE TABLE onboarding_dormant_pool_links (
 request_id TEXT PRIMARY KEY NOT NULL, pool_id TEXT NOT NULL UNIQUE,
 stage_id TEXT NOT NULL UNIQUE, repository_id TEXT NOT NULL,
 github_source TEXT NOT NULL, github_repository_id INTEGER NOT NULL CHECK(github_repository_id>0),
 github_owner_id INTEGER NOT NULL CHECK(github_owner_id>0), origin_id TEXT NOT NULL,
 request_hash TEXT NOT NULL CHECK(length(request_hash)=64),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64), payload BLOB NOT NULL CHECK(length(payload)<=16384),
 audit_sequence INTEGER NOT NULL UNIQUE REFERENCES audit(sequence)
) STRICT;
CREATE INDEX onboarding_dormant_pool_links_repo ON onboarding_dormant_pool_links(repository_id);
CREATE INDEX onboarding_dormant_pool_links_source ON onboarding_dormant_pool_links(github_source,github_repository_id);
CREATE TRIGGER onboarding_dormant_pool_links_immutable BEFORE UPDATE ON onboarding_dormant_pool_links
 BEGIN SELECT RAISE(ABORT,'dormant pool link immutable'); END;
CREATE TRIGGER onboarding_dormant_pool_links_permanent BEFORE DELETE ON onboarding_dormant_pool_links
 BEGIN SELECT RAISE(ABORT,'dormant pool link permanent'); END;
`

// Tier2LinkEnrollmentRef is a detached reference to enrollment, not proof
// supplied by a request. The writer must compare all fields with the exact
// active enrollment read via the production lookup in the same transaction.
type Tier2LinkEnrollmentRef struct {
	ID, HostID, ReviewID, ReviewRevision, ConnectionID string
	ConnectionRevision                                 int64
	OriginSHA256, ScopeSHA256, DaemonSPKISHA256        string
}

type Tier2LinkEnrollmentLookup func(context.Context, *sql.Tx, string) (Tier2LinkEnrollmentRef, error)

type Tier2LinkStockPins struct {
	RegistrationID, StageID, RepositoryID, PoolID, ProviderName, ForgeEndpoint string
	ManagementIdentity, JournalLineage, GitHubSource                           string
	PoolFingerprint, SpecFingerprint                                           string
	GitHubRepositoryID, GitHubOwnerID                                          int64
	PoolGeneration                                                             uint64
}

type Tier2DormantPoolLinkRequest struct {
	RequestID, Actor, GroupID string
	GroupPolicyRevision       int64
	Enrollment                Tier2LinkEnrollmentRef
	Stock                     Tier2LinkStockPins
}

// Tier2DormantPoolLink records historical, non-operative association. Even a
// replay after revocation only reports past evidence. No runtime component
// may use this receipt to enable a pool, change caps, issue grants or admit.
type Tier2DormantPoolLink struct {
	Request           Tier2DormantPoolLinkRequest
	StockObservedAt   time.Time
	RecordedAt        time.Time
	NeedsPolicyReview bool
	AuditSequence     int64
}

func tier2LinkDigest(v string) bool {
	return bindingFingerprint(v) && v != strings.Repeat("0", 64)
}

func validTier2LinkRequest(in Tier2DormantPoolLinkRequest) bool {
	e := in.Enrollment
	if !ValidOnboardingRequestID(in.RequestID) || !validAdminText(in.Actor, 128) || strings.TrimSpace(in.Actor) != in.Actor ||
		!routeUUID(in.GroupID) || in.GroupPolicyRevision < 0 ||
		!tier2LinkDigest(e.ID) || !validHostID(e.HostID) || !ValidOnboardingRequestID(e.ReviewID) ||
		!tier2LinkDigest(e.ReviewRevision) || !ValidOnboardingProfileID(e.ConnectionID) || e.ConnectionRevision <= 0 ||
		!tier2LinkDigest(e.OriginSHA256) || !tier2LinkDigest(e.ScopeSHA256) || !tier2LinkDigest(e.DaemonSPKISHA256) {
		return false
	}
	return validTier2StockPins(in.Stock)
}

func validTier2StockPins(p Tier2LinkStockPins) bool {
	if !routeUUID(p.RegistrationID) || !routeUUID(p.StageID) || !routeUUID(p.RepositoryID) || !routeUUID(p.PoolID) ||
		p.RegistrationID == p.StageID || p.PoolID == p.RepositoryID ||
		!bindingName(p.ProviderName) || !validAdminText(p.ForgeEndpoint, 128) ||
		!tier2LinkDigest(p.ManagementIdentity) || !tier2LinkDigest(p.JournalLineage) || !tier2LinkDigest(p.GitHubSource) ||
		!tier2LinkDigest(p.PoolFingerprint) || !tier2LinkDigest(p.SpecFingerprint) ||
		p.GitHubRepositoryID <= 0 || p.GitHubOwnerID <= 0 || p.PoolGeneration == 0 {
		return false
	}
	return true
}

func tier2LinkRequestHash(in Tier2DormantPoolLinkRequest) string {
	b, _ := json.Marshal(in)
	return evidenceDigest(append([]byte("tier2-dormant-pool-link-request/v1\x00"), b...))
}

func readTier2DormantPoolLink(ctx context.Context, tx *sql.Tx, in Tier2DormantPoolLinkRequest) (Tier2DormantPoolLink, bool, error) {
	var out Tier2DormantPoolLink
	var stored, hash, digest, pool, stage, repo, source, origin string
	var githubID, ownerID, seq int64
	err := tx.QueryRowContext(ctx, `SELECT request_hash,payload_hash,CAST(payload AS TEXT),pool_id,stage_id,repository_id,
 github_source,github_repository_id,github_owner_id,origin_id,audit_sequence FROM onboarding_dormant_pool_links WHERE request_id=?`, in.RequestID).
		Scan(&hash, &digest, &stored, &pool, &stage, &repo, &source, &githubID, &ownerID, &origin, &seq)
	if errors.Is(err, sql.ErrNoRows) {
		return out, false, nil
	}
	p := in.Stock
	if err != nil || hash != tier2LinkRequestHash(in) || len(stored) > 16384 || evidenceDigest([]byte(stored)) != digest ||
		pool != p.PoolID || stage != p.StageID || repo != p.RepositoryID || source != p.GitHubSource ||
		githubID != p.GitHubRepositoryID || ownerID != p.GitHubOwnerID || origin != p.RegistrationID ||
		!nativeAuditMatches(tx, seq, tier2DormantPoolLinkAudit, digest) || json.Unmarshal([]byte(stored), &out) != nil ||
		out.Request != in || out.AuditSequence != 0 || out.StockObservedAt.IsZero() ||
		out.RecordedAt.Before(out.StockObservedAt) {
		return Tier2DormantPoolLink{}, false, ErrTier2LinkConflict
	}
	encoded, _ := json.Marshal(out)
	if !bytes.Equal(encoded, []byte(stored)) {
		return Tier2DormantPoolLink{}, false, ErrTier2LinkConflict
	}
	out.AuditSequence = seq
	return out, true, nil
}

// LookupTier2DormantPoolLink is historical lost-response recovery. Other actors
// or changed expected identities cannot recover by knowing a request ID.
func (s *SQLiteStore) LookupTier2DormantPoolLink(ctx context.Context, in Tier2DormantPoolLinkRequest) (Tier2DormantPoolLink, bool, error) {
	if s == nil || ctx == nil || ctx.Err() != nil || !validTier2LinkRequest(in) {
		return Tier2DormantPoolLink{}, false, ErrTier2LinkManual
	}
	var out Tier2DormantPoolLink
	var found bool
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var err error
		out, found, err = readTier2DormantPoolLink(ctx, tx, in)
		return err
	})
	return out, found, err
}

func tier2LinkGroup(tx *sql.Tx, in Tier2DormantPoolLinkRequest) (bool, error) {
	p, err := sqliteBrokerPolicy(tx)
	if err != nil {
		return false, ErrTier2LinkManual
	}
	if p.Revision != in.GroupPolicyRevision {
		return false, ErrTier2LinkConflict
	}
	index, err := indexGroups(p)
	if err != nil || index.groups[in.GroupID].ID == "" || index.groups[in.GroupID].ParentID != "" {
		return false, ErrTier2LinkManual
	}
	hostKnown := len(index.byHost[in.Enrollment.HostID]) > 0
	hostMember := index.hasHost(in.GroupID, in.Enrollment.HostID)
	poolGroup := index.byPool[in.Stock.PoolID]
	if (hostKnown && !hostMember) || (poolGroup != "" && poolGroup != in.GroupID) {
		return false, ErrTier2LinkConflict
	}
	for _, g := range p.Groups {
		if g.ParentID != "" {
			continue
		}
		for _, repository := range g.Repositories {
			if repository == in.Stock.RepositoryID && g.ID != in.GroupID {
				return false, ErrTier2LinkConflict
			}
		}
	}
	knownRepo, knownPool := false, false
	for _, repo := range p.Repositories {
		knownRepo = knownRepo || repo.ID == in.Stock.RepositoryID
		for _, pool := range repo.Pools {
			if pool.ID == in.Stock.PoolID {
				if repo.ID != in.Stock.RepositoryID {
					return false, ErrTier2LinkConflict
				}
				knownPool = true
			}
		}
	}
	return !knownRepo || !knownPool || !hostMember || poolGroup == "", nil
}

// CommitTier2DormantPoolLink is the private composition seam called only by
// the installed trusted service after observing the exact disabled stock pool
// and original immutable registration, never directly from client JSON. Its
// lookup must be the configured local enrollment reader and must do no network
// work. The independent stock observation cannot fence a later remote change:
// the record remains dormant and conveys no live authorization.
func (s *SQLiteStore) CommitTier2DormantPoolLink(ctx context.Context, in Tier2DormantPoolLinkRequest, stockAt time.Time, lookup Tier2LinkEnrollmentLookup) (Tier2DormantPoolLink, error) {
	var out Tier2DormantPoolLink
	if s == nil || ctx == nil || ctx.Err() != nil || lookup == nil || !validTier2LinkRequest(in) {
		return out, ErrTier2LinkManual
	}
	err := s.transaction(ctx, func(tx *sql.Tx) error {
		prior, found, err := readTier2DormantPoolLink(ctx, tx, in)
		if err != nil || found {
			out = prior
			return err
		}
		if !tier2LinkStockFresh(s.now(), stockAt) {
			return ErrTier2LinkManual
		}
		e, err := lookup(ctx, tx, in.Enrollment.HostID)
		if err != nil || e != in.Enrollment {
			return ErrTier2LinkConflict
		}
		var c Connection
		if err = readConnection(tx, e.ConnectionID, &c); err != nil || c.State != "approved" ||
			c.Revision != e.ConnectionRevision || c.ServerKeySHA256 != e.DaemonSPKISHA256 {
			return ErrTier2LinkConflict
		}
		cfg, _, _, _, err := sqliteMetadata(tx)
		if err != nil {
			return err
		}
		host, known := cfg.Hosts[e.HostID]
		if !known || (host.Mode != "disabled" && host.Mode != "draining") {
			return ErrTier2LinkManual
		}
		needsPolicy, err := tier2LinkGroup(tx, in)
		if err != nil {
			return err
		}
		p := in.Stock
		var conflict bool
		if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM onboarding_dormant_pool_links WHERE pool_id=? OR stage_id=?
 OR (repository_id=? AND (github_source<>? OR github_repository_id<>? OR github_owner_id<>? OR origin_id<>?))
 OR (github_source=? AND github_repository_id=? AND (repository_id<>? OR github_owner_id<>? OR origin_id<>?)))`,
			p.PoolID, p.StageID, p.RepositoryID, p.GitHubSource, p.GitHubRepositoryID, p.GitHubOwnerID, p.RegistrationID,
			p.GitHubSource, p.GitHubRepositoryID, p.RepositoryID, p.GitHubOwnerID, p.RegistrationID).Scan(&conflict); err != nil {
			return err
		}
		if conflict {
			return ErrTier2LinkConflict
		}
		now := s.now().UTC()
		if !tier2LinkStockFresh(now, stockAt) || ctx.Err() != nil {
			return ErrTier2LinkManual
		}
		out = Tier2DormantPoolLink{Request: in, StockObservedAt: stockAt.UTC(), RecordedAt: now, NeedsPolicyReview: needsPolicy}
		payload, err := json.Marshal(out)
		if err != nil || len(payload) > 16384 {
			return ErrTier2LinkManual
		}
		digest := evidenceDigest(payload)
		if err := sqliteAudit(tx, tier2DormantPoolLinkAudit, digest, now); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, "SELECT max(sequence) FROM audit").Scan(&out.AuditSequence); err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `INSERT INTO onboarding_dormant_pool_links
 (request_id,pool_id,stage_id,repository_id,github_source,github_repository_id,github_owner_id,origin_id,
  request_hash,payload_hash,payload,audit_sequence) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`,
			in.RequestID, p.PoolID, p.StageID, p.RepositoryID, p.GitHubSource, p.GitHubRepositoryID, p.GitHubOwnerID,
			p.RegistrationID, tier2LinkRequestHash(in), digest, payload, out.AuditSequence); err != nil {
			return err
		}
		if !tier2LinkStockFresh(s.now(), stockAt) {
			return ErrTier2LinkManual
		}
		return nil
	})
	if err != nil {
		return Tier2DormantPoolLink{}, err
	}
	return out, nil
}

func tier2LinkStockFresh(now, observed time.Time) bool {
	return !observed.IsZero() && !now.Before(observed) && now.Sub(observed) < 5*time.Second
}
