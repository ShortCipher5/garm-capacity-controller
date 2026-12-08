-- Proposal only: intentionally unnumbered and not called by an opener.
-- Run as part of a separately approved migration transaction, after the
-- existing onboarding_reviews and onboarding_connections schemas.
-- No backfill: old reviews, manual enrollment, and static/setup reviews
-- have no qualified origin record.
CREATE TABLE onboarding_review_connection_identity (
    review_id TEXT PRIMARY KEY NOT NULL REFERENCES onboarding_reviews(id),
    review_revision TEXT NOT NULL CHECK (
        length(review_revision) = 64 AND instr(review_revision, char(0)) = 0
        AND review_revision NOT GLOB '*[^0-9a-f]*'
        AND review_revision <> printf('%064d', 0)
    ),
    connection_id TEXT NOT NULL REFERENCES onboarding_connections(id),
    connection_revision INTEGER NOT NULL CHECK (connection_revision BETWEEN 1 AND 9007199254740991),
    origin_sha256 TEXT NOT NULL CHECK (
        length(origin_sha256) = 64 AND instr(origin_sha256, char(0)) = 0
        AND origin_sha256 NOT GLOB '*[^0-9a-f]*'
        AND origin_sha256 <> printf('%064d', 0)
    ),
    scope_sha256 TEXT NOT NULL CHECK (
        length(scope_sha256) = 64 AND instr(scope_sha256, char(0)) = 0
        AND scope_sha256 NOT GLOB '*[^0-9a-f]*'
        AND scope_sha256 <> printf('%064d', 0)
    ),
    daemon_spki_sha256 TEXT NOT NULL CHECK (
        length(daemon_spki_sha256) = 64 AND instr(daemon_spki_sha256, char(0)) = 0
        AND daemon_spki_sha256 NOT GLOB '*[^0-9a-f]*'
        AND daemon_spki_sha256 <> printf('%064d', 0)
    ),
    identity_observed_at TEXT NOT NULL CHECK (
        length(identity_observed_at) BETWEEN 20 AND 30
        AND instr(identity_observed_at, char(0)) = 0
        AND substr(identity_observed_at, -1) = 'Z'
    )
) STRICT;

CREATE TRIGGER onboarding_review_connection_identity_insert_scope
BEFORE INSERT ON onboarding_review_connection_identity
WHEN EXISTS (
    SELECT 1 FROM onboarding_review_connection_identity WHERE review_id = NEW.review_id
) OR NOT EXISTS (
    SELECT 1
    FROM onboarding_reviews AS r
    JOIN onboarding_connections AS c ON c.id = r.profile
    WHERE r.id = NEW.review_id AND r.revision = NEW.review_revision
      AND r.profile = NEW.connection_id
      AND r.current = 1 AND r.consumed_by = ''
      AND c.state = 'approved' AND c.revision = NEW.connection_revision
)
BEGIN
    SELECT RAISE(ABORT, 'current approved review connection required');
END;

CREATE TRIGGER onboarding_review_connection_identity_immutable_update
BEFORE UPDATE ON onboarding_review_connection_identity
BEGIN
    SELECT RAISE(ABORT, 'onboarding review origin is immutable');
END;

CREATE TRIGGER onboarding_review_connection_identity_immutable_delete
BEFORE DELETE ON onboarding_review_connection_identity
BEGIN
    SELECT RAISE(ABORT, 'onboarding review origin is immutable');
END;
