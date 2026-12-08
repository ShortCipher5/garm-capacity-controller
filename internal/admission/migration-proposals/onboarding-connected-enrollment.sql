-- Composed after the unnumbered #541 review-origin schema, with no backfill.
CREATE TABLE onboarding_connection_enrollments (
 id TEXT PRIMARY KEY NOT NULL CHECK(length(id)=64),
 host_id TEXT NOT NULL,
 review_id TEXT NOT NULL UNIQUE REFERENCES onboarding_review_connection_identity(review_id),
 connection_id TEXT NOT NULL REFERENCES onboarding_connections(id),
 connection_revision INTEGER NOT NULL CHECK(connection_revision>0),
 origin_sha256 TEXT NOT NULL CHECK(length(origin_sha256)=64),
 scope_sha256 TEXT NOT NULL CHECK(length(scope_sha256)=64),
 daemon_spki_sha256 TEXT NOT NULL CHECK(length(daemon_spki_sha256)=64),
 document BLOB NOT NULL,
 revoked_at TEXT
) STRICT;
CREATE UNIQUE INDEX onboarding_enrollment_active_host ON onboarding_connection_enrollments(host_id) WHERE revoked_at IS NULL;
CREATE UNIQUE INDEX onboarding_enrollment_active_connection ON onboarding_connection_enrollments(connection_id) WHERE revoked_at IS NULL;
CREATE INDEX onboarding_enrollment_origin_lineage ON onboarding_connection_enrollments(origin_sha256);
CREATE INDEX onboarding_enrollment_daemon_lineage ON onboarding_connection_enrollments(daemon_spki_sha256);

CREATE TRIGGER onboarding_enrollment_exact_review BEFORE INSERT ON onboarding_connection_enrollments
WHEN NEW.revoked_at IS NOT NULL OR NOT EXISTS (
 SELECT 1 FROM onboarding_review_connection_identity i
 JOIN onboarding_reviews r ON r.id=i.review_id
 JOIN onboarding_connections c ON c.id=i.connection_id
 WHERE i.review_id=NEW.review_id AND i.connection_id=NEW.connection_id AND i.connection_revision=NEW.connection_revision
 AND i.origin_sha256=NEW.origin_sha256 AND i.scope_sha256=NEW.scope_sha256 AND i.daemon_spki_sha256=NEW.daemon_spki_sha256
 AND r.profile=i.connection_id AND r.revision=i.review_revision AND r.current=1 AND r.consumed_by=''
 AND c.state='approved' AND c.revision=i.connection_revision
) OR EXISTS (
 SELECT 1 FROM onboarding_connection_enrollments e
 WHERE (e.host_id=NEW.host_id OR e.connection_id=NEW.connection_id OR e.origin_sha256=NEW.origin_sha256 OR e.daemon_spki_sha256=NEW.daemon_spki_sha256)
 AND (e.host_id<>NEW.host_id OR e.connection_id<>NEW.connection_id OR e.origin_sha256<>NEW.origin_sha256
   OR e.scope_sha256<>NEW.scope_sha256 OR e.daemon_spki_sha256<>NEW.daemon_spki_sha256)
)
BEGIN SELECT RAISE(ABORT, 'onboarding enrollment lineage mismatch'); END;

CREATE TRIGGER onboarding_enrollment_revocation_only BEFORE UPDATE ON onboarding_connection_enrollments
WHEN OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL OR NEW.id IS NOT OLD.id OR NEW.host_id IS NOT OLD.host_id
 OR NEW.review_id IS NOT OLD.review_id OR NEW.connection_id IS NOT OLD.connection_id OR NEW.connection_revision IS NOT OLD.connection_revision
 OR NEW.origin_sha256 IS NOT OLD.origin_sha256 OR NEW.scope_sha256 IS NOT OLD.scope_sha256
 OR NEW.daemon_spki_sha256 IS NOT OLD.daemon_spki_sha256 OR NEW.document IS NOT OLD.document
BEGIN SELECT RAISE(ABORT, 'onboarding enrollment is immutable except for revocation'); END;
CREATE TRIGGER onboarding_enrollment_no_delete BEFORE DELETE ON onboarding_connection_enrollments
BEGIN SELECT RAISE(ABORT, 'onboarding enrollment history is immutable'); END;
