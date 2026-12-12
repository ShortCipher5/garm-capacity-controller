//go:build linux

package dirintake

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

const (
	CommissionReceiptVersion = "garm-dir-broker-commission/v1"
)

// CommissionRequest binds an allocation-scoped pre-registration broker to the
// exact authenticated numeric GitHub runner ID, owner generation, writer
// generation, and controlled workflow scope during normal stock CREATE before
// START. Provider JSON never supplies trust; every identity comes from the
// writer's verified stock observation and live owner epoch.
type CommissionRequest struct {
	Allocation           nativeidentity.DirAllocation `json:"allocation"`
	RunnerID             int64                        `json:"runner_id"`
	RunnerName           string                       `json:"runner_name"`
	OwnerIncarnation     string                       `json:"owner_incarnation"`
	OwnerScopeSHA256     string                       `json:"owner_scope_sha256"`
	WriterGeneration     uint64                       `json:"writer_generation"`
	RequestKey           string                       `json:"request_key"`
	RunnerRelease        string                       `json:"runner_release"`
	RunnerArch           string                       `json:"runner_arch"`
	WorkflowLane         string                       `json:"workflow_lane"`
	RepositoryNumericID  int64                        `json:"repository_numeric_id,omitempty"`
	AllowedRepositoryIDs []int64                      `json:"allowed_repository_ids,omitempty"`
	AllowedWorkflowIDs   []int64                      `json:"allowed_workflow_ids"`
}

func validSortedPositiveIDs(ids []int64, limit int) bool {
	if len(ids) == 0 || len(ids) > limit {
		return false
	}
	var prev int64
	for _, id := range ids {
		if id <= 0 || id <= prev {
			return false
		}
		prev = id
	}
	return true
}

func (r CommissionRequest) Valid() bool {
	if !r.Allocation.Valid() || !r.Allocation.Staged() ||
		r.RunnerID <= 0 || r.RunnerName == "" || len(r.RunnerName) > 128 ||
		!validHex32(r.OwnerIncarnation) || !validHex32(r.OwnerScopeSHA256) ||
		r.Allocation.OwnerIncarnation != r.OwnerIncarnation ||
		r.Allocation.OwnerScopeSHA256 != r.OwnerScopeSHA256 ||
		r.WriterGeneration == 0 || r.RequestKey != r.Allocation.RequestKey ||
		r.WorkflowLane != protectedboot.WorkflowLaneControlledTest ||
		!validSortedPositiveIDs(r.AllowedWorkflowIDs, 64) {
		return false
	}
	if r.RepositoryNumericID < 0 {
		return false
	}
	if len(r.AllowedRepositoryIDs) > 0 {
		if !validSortedPositiveIDs(r.AllowedRepositoryIDs, 64) {
			return false
		}
		if r.RepositoryNumericID > 0 {
			found := false
			for _, id := range r.AllowedRepositoryIDs {
				if id == r.RepositoryNumericID {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	if _, err := protectedboot.ApprovedRunnerArchiveFor(r.RunnerRelease, r.RunnerArch); err != nil {
		return false
	}
	return true
}

// CommissionStatement is the immutable, broker-signed commissioning handoff
// persisted by the writer BEFORE START and delivered to the stopped guest via
// protected bootstrap.
type CommissionStatement struct {
	Version          string                              `json:"version"`
	BrokerID         string                              `json:"broker_id"`
	AllocationSHA256 string                              `json:"allocation_sha256"`
	RequestKey       string                              `json:"request_key"`
	RunnerID         int64                               `json:"runner_id"`
	RunnerName       string                              `json:"runner_name"`
	OwnerIncarnation string                              `json:"owner_incarnation"`
	OwnerScopeSHA256 string                              `json:"owner_scope_sha256"`
	WriterGeneration uint64                              `json:"writer_generation"`
	Mediation        protectedboot.ControlPlaneMediation `json:"mediation"`
	CommissionedAt   time.Time                           `json:"commissioned_at"`
	Continuity       *ContinuityEnvelope                 `json:"continuity,omitempty"`
}

type CommissionReceipt struct {
	Statement    CommissionStatement `json:"statement"`
	SignatureHex string              `json:"signature_hex"`
}

func canonicalCommissionBytes(stmt CommissionStatement) ([]byte, error) {
	raw, err := json.Marshal(stmt)
	if err != nil {
		return nil, err
	}
	return append([]byte("garm-dir-broker-commission-sign/v1\x00"), raw...), nil
}

func SignCommissionStatement(stmt CommissionStatement, signer ed25519.PrivateKey) (CommissionReceipt, error) {
	if len(signer) != ed25519.PrivateKeySize || stmt.Version != CommissionReceiptVersion {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	msg, err := canonicalCommissionBytes(stmt)
	if err != nil {
		return CommissionReceipt{}, ErrIntakeConflict
	}
	sig := ed25519.Sign(signer, msg)
	return CommissionReceipt{
		Statement:    stmt,
		SignatureHex: hex.EncodeToString(sig),
	}, nil
}

// VerifyCommissionReceipt authenticates a broker commissioning receipt against
// the broker's pinned Ed25519 public key and exact CommissionRequest binding.
func VerifyCommissionReceipt(rcpt CommissionReceipt, brokerPub ed25519.PublicKey, req CommissionRequest) error {
	if len(brokerPub) != ed25519.PublicKeySize || !req.Valid() {
		return ErrIntakeConflict
	}
	stmt := rcpt.Statement
	if stmt.Version != CommissionReceiptVersion || !validHex32(stmt.BrokerID) ||
		stmt.AllocationSHA256 != req.Allocation.Digest() ||
		stmt.RequestKey != req.RequestKey ||
		stmt.RunnerID != req.RunnerID ||
		stmt.RunnerName != req.RunnerName ||
		stmt.OwnerIncarnation != req.OwnerIncarnation ||
		stmt.OwnerScopeSHA256 != req.OwnerScopeSHA256 ||
		stmt.WriterGeneration != req.WriterGeneration ||
		stmt.CommissionedAt.IsZero() {
		return ErrIntakeConflict
	}
	if err := protectedboot.ValidateMediation(&stmt.Mediation, req.RunnerRelease); err != nil {
		return err
	}
	if stmt.Mediation.RunnerArch != req.RunnerArch || stmt.Mediation.CAPEM == "" {
		return ErrIntakeConflict
	}
	sig, err := hex.DecodeString(rcpt.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize || hex.EncodeToString(sig) != rcpt.SignatureHex {
		return ErrIntakeConflict
	}
	msg, err := canonicalCommissionBytes(stmt)
	if err != nil || !ed25519.Verify(brokerPub, msg, sig) {
		return ErrIntakeConflict
	}
	return nil
}

func deterministicBrokerID(pub ed25519.PublicKey, allocSHA, anchorAuthority, anchorScope string) string {
	h := sha256.New()
	h.Write([]byte("garm-dir-broker-id/v1\x00"))
	h.Write(pub)
	h.Write([]byte("\x00" + allocSHA + "\x00" + anchorAuthority + "\x00" + anchorScope))
	return hex.EncodeToString(h.Sum(nil))
}

// BrokerCommissioner is implemented by *Broker (in-process) and *AuthorityClient
// (over pinned TLS 1.3 mTLS) so normal stock CREATE commissions the per-runner
// broker before START and recovers lost ACKs without reprovisioning.
type BrokerCommissioner interface {
	Commission(ctx context.Context, req CommissionRequest) (CommissionReceipt, error)
	ReadCommission(ctx context.Context, req CommissionRequest) (CommissionReceipt, error)
}
