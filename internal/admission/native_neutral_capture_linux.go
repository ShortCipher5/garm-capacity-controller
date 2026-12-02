//go:build linux

package admission

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/neutralcapture"
)

var errNeutralPermit = errors.New("neutral capture original permit unavailable")

const neutralCaptureMaxBody = neutralcapture.MaxBodyBytes

const sqliteNeutralPermitSchema = `
CREATE TABLE IF NOT EXISTS native_neutral_launches (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_runner_bindings(permit_id),
 payload TEXT NOT NULL CHECK(length(payload)<=16384),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT;
CREATE TABLE IF NOT EXISTS native_neutral_consumptions (
 permit_id TEXT PRIMARY KEY NOT NULL REFERENCES native_neutral_launches(permit_id),
 launch_hash TEXT NOT NULL CHECK(length(launch_hash)=64),
 stop_claim_id TEXT NOT NULL UNIQUE REFERENCES native_retirement_claims(claim_id),
 payload_hash TEXT NOT NULL CHECK(length(payload_hash)=64),
 payload BLOB NOT NULL CHECK(length(payload) BETWEEN 1 AND 65536),
 record_sequence INTEGER UNIQUE NOT NULL REFERENCES audit(sequence)
) STRICT;
CREATE TRIGGER IF NOT EXISTS native_neutral_launch_immutable BEFORE UPDATE ON native_neutral_launches BEGIN SELECT RAISE(ABORT,'neutral launch immutable'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_launch_permanent BEFORE DELETE ON native_neutral_launches BEGIN SELECT RAISE(ABORT,'neutral launch permanent'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_consume_immutable BEFORE UPDATE ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'neutral slot immutable'); END;
CREATE TRIGGER IF NOT EXISTS native_neutral_consume_permanent BEFORE DELETE ON native_neutral_consumptions BEGIN SELECT RAISE(ABORT,'neutral slot permanent'); END;
PRAGMA user_version=33;`

type neutralLaunchRecord struct {
	PermitID, EnvelopeDigest, StartClaimID string
	Facts                                  nativeapi.ProtectedLaunchFacts
	RecordedAt                             time.Time
}

// neutralCaptureExpectation is rebuilt from canonical evidence, never from the submission.
type neutralCaptureExpectation struct {
	Envelope                                          NativeExecutionEnvelope
	EnvelopeDigest, ParentClaimID, OwnerClientLeaf    string
	Launch                                            neutralLaunchRecord
	StockSourceIdentity, StockPoolID, StockInstanceID string
	Stop                                              NativeRetirementClaim
	Settlement                                        NativeRetirementReceipt
	settlementSeq                                     int64
}

// neutralLaunchCanonical binds the role-local boot observation to (but does
// not derive it from) the immutable runner and successful exact guarded START.
func neutralLaunchCanonical(tx *sql.Tx, permit string, f nativeapi.ProtectedLaunchFacts) (neutralLaunchRecord, NativeRunnerBinding, NativeOperationClaim, error) {
	var r neutralLaunchRecord
	var b NativeRunnerBinding
	var start NativeOperationClaim
	if !routeUUID(f.ResourceID) || !routeUUID(f.BootID) || f.ReadAt.IsZero() {
		return r, b, start, errNeutralPermit
	}
	env, digest, err := nativeEnvelopeRecord(tx, permit)
	if err != nil {
		return r, b, start, err
	}
	b, err = nativeRunnerBinding(tx, permit)
	if err != nil || b.EnvelopeDigest != digest || !routeUUID(b.Instance.ID) || !routeUUID(b.Instance.Pool) {
		return r, b, start, errNeutralPermit
	}
	boot, err := nativeBootstrapReceipt(tx, permit)
	if err != nil || boot.Record.Outcome != "verified" || boot.Record.ResourceID != f.ResourceID || boot.Record.EnvelopeDigest != digest {
		return r, b, start, errNeutralPermit
	}
	start, err = nativeOperationByStep(tx, permit, NativeStart)
	if err != nil || start.EnvelopeDigest != digest || !counterLaunchMatches(f, b, env.NativeName, boot.Record.LaunchSHA256, start.ClaimedAt) {
		return r, b, start, errNeutralPermit
	}
	success, err := nativeReceiptRecord(tx, start.ID, "succeeded")
	if err != nil || success.Record.ResourceID != f.ResourceID || success.Record.EnvelopeDigest != digest {
		return r, b, start, errNeutralPermit
	}
	return neutralLaunchRecord{PermitID: permit, EnvelopeDigest: digest, StartClaimID: start.ID, Facts: f}, b, start, nil
}

// recordNeutralLaunch accepts only the opaque live corroboration from the
// original registration, before terminal job evidence or any STOP claim.
func (s *SQLiteStore) recordNeutralLaunch(ctx context.Context, launch NativeCounterLaunch) error {
	b := launch.registration
	if s == nil || ctx == nil || ctx.Err() != nil || b == nil || b.store != s {
		return errNeutralPermit
	}
	return s.transaction(ctx, func(tx *sql.Tx) error {
		f, ok := launch.Facts()
		now := s.now().UTC()
		if !ok || !nativeEvidenceFresh(tx, f.ReadAt, now) {
			return errNeutralPermit
		}
		r, binding, _, err := neutralLaunchCanonical(tx, b.permit, f)
		if err != nil || binding.ResourceID != b.resource || binding.Runner.RunnerID != b.runner ||
			binding.StockSourceIdentity != b.stockSource || binding.Instance.ID != b.row || binding.Instance.Pool != b.pool {
			return errNeutralPermit
		}
		env, _, err := nativeEnvelopeRecord(tx, b.permit)
		_, ready, epoch, _, metaErr := sqliteMetadata(tx)
		if err != nil || metaErr != nil || !ready || epoch != env.ReconciliationEpoch {
			return errNeutralPermit
		}
		var late bool
		err = tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM native_job_observations WHERE permit_id=? AND state='completed'
 UNION ALL SELECT 1 FROM native_retirement_claims WHERE permit_id=?
 UNION ALL SELECT 1 FROM audit WHERE (request_key=? AND kind IN ('native_neutral_launch_recorded','native_job_completed'))
 OR (request_key=? AND kind='native_retirement_claimed'))`, b.permit, b.permit, b.permit, b.permit+":"+NativeRetireStop).Scan(&late)
		if err != nil || late {
			return errNeutralPermit
		}
		r.RecordedAt = now
		raw, h, err := nativeJSON(r)
		if err != nil {
			return err
		}
		seq, err := nativeAuditSequence(tx, "native_neutral_launch_recorded", b.permit, now)
		if err != nil {
			return err
		}
		if _, err = tx.Exec("INSERT INTO native_neutral_launches VALUES(?,?,?,?)", b.permit, raw, h, seq); err != nil {
			return err
		}
		if z, ok := launch.Facts(); !ok || z != f {
			return errNeutralPermit
		}
		return nil
	})
}

func neutralLaunchRead(tx *sql.Tx, permit string) (r neutralLaunchRecord, h string, seq int64, err error) {
	var raw string
	if err = tx.QueryRow("SELECT payload,payload_hash,record_sequence FROM native_neutral_launches WHERE permit_id=?", permit).Scan(&raw, &h, &seq); err != nil {
		return
	}
	corrupt := len(raw) > 16384 || json.Unmarshal([]byte(raw), &r) != nil || r.PermitID != permit || r.RecordedAt.IsZero() ||
		r.RecordedAt.Before(r.Facts.ReadAt) || !nativeAuditMatches(tx, seq, "native_neutral_launch_recorded", permit)
	canon, digest, e := nativeJSON(r)
	if corrupt || e != nil || canon != raw || digest != h {
		err = errNeutralPermit
	}
	return
}

func neutralExpected(tx *sql.Tx, permit string) (want neutralCaptureExpectation, h string, err error) {
	r, h, launchSeq, err := neutralLaunchRead(tx, permit)
	if err != nil {
		return want, "", err
	}
	base, b, start, err := neutralLaunchCanonical(tx, permit, r.Facts)
	if err != nil || base.StartClaimID != r.StartClaimID || base.EnvelopeDigest != r.EnvelopeDigest {
		return want, "", errNeutralPermit
	}
	env, _, err := nativeEnvelopeRecord(tx, permit)
	if err != nil {
		return want, "", err
	}
	domain, err := nativeDomainRecord(tx, env.DomainBindingSequence)
	if err != nil {
		return want, "", err
	}
	stop, err := nativeRetirementClaimByStep(tx, permit, NativeRetireStop)
	if err != nil || !stop.ClaimedAt.After(r.RecordedAt) {
		return want, "", errNeutralPermit
	}
	var stopSeq int64
	if err := tx.QueryRow("SELECT record_sequence FROM native_retirement_claims WHERE claim_id=?", stop.ID).Scan(&stopSeq); err != nil || stopSeq <= launchSeq {
		return want, "", errNeutralPermit
	}
	success, err := nativeRetirementReceipt(tx, stop.ID, "succeeded")
	if err != nil || success.Record.ResourceID != r.Facts.ResourceID || success.Record.DomainID != env.DomainID ||
		success.Record.PolicyDigest != env.PolicyDigest || success.Record.NativeName != env.NativeName || !routeUUID(success.Record.OperationID) {
		return want, "", errNeutralPermit
	}
	var settlementSeq int64
	if err := tx.QueryRow("SELECT record_sequence FROM native_retirement_receipts WHERE claim_id=? AND kind='succeeded'", stop.ID).Scan(&settlementSeq); err != nil || settlementSeq <= stopSeq {
		return want, "", errNeutralPermit
	}
	return neutralCaptureExpectation{settlementSeq: settlementSeq, Envelope: env, EnvelopeDigest: r.EnvelopeDigest, ParentClaimID: start.ParentClaimID, OwnerClientLeaf: domain.Spec.OwnerClientLeaf,
		Launch: r, StockSourceIdentity: b.StockSourceIdentity, StockPoolID: b.Instance.Pool, StockInstanceID: b.Instance.ID, Stop: stop, Settlement: success}, h, nil
}

// consumeNeutralCapture is a private, unwired receipt boundary. The peer
// state must originate from the trusted server-side mTLS handshake. The only
// supplied identity selector, permit, locates a ledger row; it grants nothing.
// No caller supplies scope, expected clocks, a validator, or an owner leaf.
func (s *SQLiteStore) consumeNeutralCapture(ctx context.Context, state *tls.ConnectionState, permit string, payload []byte) error {
	if s == nil || ctx == nil || ctx.Err() != nil || len(payload) == 0 || len(payload) > neutralCaptureMaxBody ||
		state == nil || len(state.PeerCertificates) == 0 || state.PeerCertificates[0] == nil {
		return errNeutralPermit
	}
	owner, err := AuthenticateNativeOwner(state)
	if err != nil {
		return errNeutralPermit
	}
	raw := bytes.Clone(payload)
	if !validNeutralCaptureBody(raw) {
		return errNeutralPermit
	}
	digest := sha256.Sum256(raw)
	return s.transaction(ctx, func(tx *sql.Tx) error {
		var seen bool
		err := tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM native_neutral_consumptions WHERE permit_id=?
 UNION ALL SELECT 1 FROM native_retirement_claims WHERE permit_id=? AND step='delete'
 UNION ALL SELECT 1 FROM audit WHERE (kind='native_neutral_capture_consumed' AND request_key=?) OR (kind='native_retirement_claimed' AND request_key=?))`, permit, permit, permit, permit+":"+NativeRetireDelete).Scan(&seen)
		if err != nil || seen {
			return errNeutralPermit
		}
		want, h, err := neutralExpected(tx, permit)
		if err != nil || want.OwnerClientLeaf != owner.leaf {
			return errNeutralPermit
		}
		_, ready, epoch, _, err := sqliteMetadata(tx)
		if err != nil || !ready || epoch != want.Envelope.ReconciliationEpoch {
			return errNeutralPermit
		}
		now := s.now().UTC()
		if !now.Before(owner.expires) {
			return errNeutralPermit
		}
		if _, err := neutralcapture.Validate(raw, state, neutralWireExpectation(want), now); err != nil || ctx.Err() != nil {
			return errNeutralPermit
		}
		seq, err := nativeAuditSequence(tx, "native_neutral_capture_consumed", permit, now)
		if err != nil {
			return err
		}
		_, err = tx.Exec(`INSERT INTO native_neutral_consumptions
 (permit_id, launch_hash, stop_claim_id, payload_hash, payload, record_sequence) VALUES(?,?,?,?,?,?)`,
			permit, h, want.Stop.ID, hex.EncodeToString(digest[:]), raw, seq)
		return err
	})
}

// neutralWireExpectation projects only canonical read-side provenance. It
// deliberately has no access to request bytes or TLS claim names.
func neutralWireExpectation(want neutralCaptureExpectation) neutralcapture.Expectation {
	return neutralcapture.Expectation{
		Scope: neutralcapture.Scope{
			PermitID: want.Envelope.PermitID, ParentClaimID: want.ParentClaimID,
			EnvelopeDigest: want.EnvelopeDigest, DomainID: want.Envelope.DomainID, PolicyDigest: want.Envelope.PolicyDigest,
			ReconciliationEpoch: want.Envelope.ReconciliationEpoch, DomainBindingSequence: want.Envelope.DomainBindingSequence,
			ResourceID: want.Launch.Facts.ResourceID, BootID: want.Launch.Facts.BootID, InitStartTicks: want.Launch.Facts.StartTicks,
			ManifestDigest: want.Launch.Facts.ManifestSHA256, StockSourceIdentity: want.StockSourceIdentity,
			StockPoolID: want.StockPoolID, StockInstanceID: want.StockInstanceID, RunnerAgentID: want.Launch.Facts.RunnerAgentID,
			StopClaimID: want.Stop.ID, StopIntentDigest: want.Stop.IntentDigest, StopOperationID: want.Settlement.Record.OperationID,
		},
		OwnerLeaf: want.OwnerClientLeaf, CgroupDevice: want.Launch.Facts.CgroupDevice, CgroupInode: want.Launch.Facts.CgroupInode,
		LaunchNotBefore: want.Launch.RecordedAt, StopClaimedAt: want.Stop.ClaimedAt, StopSettledAt: want.Settlement.ObservedAt,
	}
}

// validNeutralCaptureBody bounds the receipt and rejects non-object and
// noncompact JSON. The typed verifier remains responsible for the
// exact wire version, fields and canonical field order.
func validNeutralCaptureBody(raw []byte) bool {
	if len(raw) < 2 || len(raw) > neutralCaptureMaxBody || raw[0] != '{' || raw[len(raw)-1] != '}' {
		return false
	}
	var compact bytes.Buffer
	return json.Compact(&compact, raw) == nil && bytes.Equal(raw, compact.Bytes())
}

type pendingNeutralCapture struct {
	Payload []byte
	Digest  string
}

// readPendingNeutralCapture is a restart-safe staging read, not a delivery
// acknowledgement, export endpoint, claim, or proof of workload usage. No
// process may turn this into a metrics result without the independent join.
func (s *SQLiteStore) readPendingNeutralCapture(ctx context.Context, permit string) (pendingNeutralCapture, error) {
	var got pendingNeutralCapture
	if s == nil || ctx == nil || ctx.Err() != nil {
		return got, errNeutralPermit
	}
	err := s.readTransaction(ctx, func(tx *sql.Tx) error {
		var readErr error
		got, readErr = neutralCaptureRead(tx, permit)
		return readErr
	})
	if err != nil {
		return pendingNeutralCapture{}, err
	}
	return got, nil
}

func neutralCaptureRead(tx *sql.Tx, permit string) (pendingNeutralCapture, error) {
	var got pendingNeutralCapture
	var launchHash, stop string
	var consumed int64
	// Bound bytes read even if the stored CHECK constraint was bypassed.
	err := tx.QueryRow(`SELECT launch_hash,stop_claim_id,payload_hash,
 CASE WHEN typeof(payload)='blob' AND length(payload) BETWEEN 1 AND ? THEN payload END,
 record_sequence FROM native_neutral_consumptions WHERE permit_id=?`, neutralCaptureMaxBody, permit).
		Scan(&launchHash, &stop, &got.Digest, &got.Payload, &consumed)
	if errors.Is(err, sql.ErrNoRows) {
		seen, auditErr := neutralHistorySeen(tx, permit)
		if seen || auditErr != nil {
			return pendingNeutralCapture{}, errNeutralPermit
		}
		return pendingNeutralCapture{}, sql.ErrNoRows
	}
	if err != nil || !validNeutralCaptureBody(got.Payload) ||
		!nativeAuditMatches(tx, consumed, "native_neutral_capture_consumed", permit) {
		return pendingNeutralCapture{}, errNeutralPermit
	}
	bodyHash := sha256.Sum256(got.Payload)
	if hex.EncodeToString(bodyHash[:]) != got.Digest {
		return pendingNeutralCapture{}, errNeutralPermit
	}
	expect, expectedHash, err := neutralExpected(tx, permit)
	if err != nil || expectedHash != launchHash || expect.Stop.ID != stop || consumed <= expect.settlementSeq {
		return pendingNeutralCapture{}, errNeutralPermit
	}
	return got, nil
}

func neutralHistorySeen(tx *sql.Tx, permit string) (bool, error) {
	var seen bool
	err := tx.QueryRow("SELECT EXISTS(SELECT 1 FROM audit WHERE kind='native_neutral_capture_consumed' AND request_key=?)", permit).Scan(&seen)
	return seen, err
}

func (s *SQLiteStore) checkNeutralCaptures(ctx context.Context) error {
	return s.readTransaction(ctx, checkNeutralCaptureRows)
}

func checkNeutralCaptureRows(tx *sql.Tx) error {
	var missing bool
	err := tx.QueryRow(`SELECT EXISTS(
 SELECT 1 FROM audit a LEFT JOIN native_neutral_launches n ON n.record_sequence=a.sequence AND n.permit_id=a.request_key WHERE a.kind='native_neutral_launch_recorded' AND n.permit_id IS NULL
 UNION ALL SELECT 1 FROM audit a LEFT JOIN native_neutral_consumptions n ON n.record_sequence=a.sequence AND n.permit_id=a.request_key WHERE a.kind='native_neutral_capture_consumed' AND n.permit_id IS NULL
 UNION ALL SELECT 1 FROM native_neutral_consumptions c LEFT JOIN native_neutral_launches l ON l.permit_id=c.permit_id WHERE l.permit_id IS NULL)`).Scan(&missing)
	if err != nil || missing {
		return errNeutralPermit
	}
	rows, err := tx.Query("SELECT permit_id FROM native_neutral_launches ORDER BY record_sequence")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var permit string
		if err := rows.Scan(&permit); err != nil {
			return err
		}
		r, _, seq, err := neutralLaunchRead(tx, permit)
		if err != nil {
			return err
		}
		want, _, _, err := neutralLaunchCanonical(tx, permit, r.Facts)
		if err != nil || want.StartClaimID != r.StartClaimID || want.EnvelopeDigest != r.EnvelopeDigest {
			return errNeutralPermit
		}
		var stopSeq int64
		err = tx.QueryRow("SELECT record_sequence FROM native_retirement_claims WHERE permit_id=? AND step='stop'", permit).Scan(&stopSeq)
		if err != nil && !errors.Is(err, sql.ErrNoRows) || err == nil && stopSeq <= seq {
			return errNeutralPermit
		}
		if _, err := neutralCaptureRead(tx, permit); err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return rows.Err()
}
