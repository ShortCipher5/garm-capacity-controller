package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirExclusionVersion = "garm-native-dir-installed-exclusion/v1"

// The commissioned host enforcer vouches that the pinned policy excludes
// all other use of the original loop index, mount and backing inode (including
// path handles). Its fence must remain enforced through an in-flight syscall.
// The time window limits when the custodian can start a new operation.
type DirExclusionStatement struct {
	Version          string    `json:"version"`
	AllocationSHA256 string    `json:"allocation_sha256"`
	PolicyGeneration uint64    `json:"policy_generation,omitempty"`
	PolicySHA256     string    `json:"policy_sha256"`
	OriginalSHA256   string    `json:"original_sha256"`
	DeleteClaim      string    `json:"delete_claim"`
	DeleteOperation  string    `json:"delete_operation"`
	PathsSHA256      string    `json:"paths_sha256"`
	Challenge        string    `json:"challenge"`
	ObservedAt       time.Time `json:"observed_at"`
	ExpiresAt        time.Time `json:"expires_at"`
}

type DirExclusionEnvelope struct {
	Statement DirExclusionStatement `json:"statement"`
	Signature string                `json:"signature"`
}

type DirExclusion struct{ statement DirExclusionStatement }

func VerifyDirExclusion(raw []byte, key ed25519.PublicKey, policy, challenge string, now time.Time) (DirExclusion, error) {
	return VerifyDirExclusionWithGeneration(raw, key, policy, 0, challenge, now)
}

func VerifyDirExclusionWithGeneration(raw []byte, key ed25519.PublicKey, policy string, policyGeneration uint64, challenge string, now time.Time) (DirExclusion, error) {
	var env DirExclusionEnvelope
	if len(raw) == 0 || len(raw) > 4096 || !dirDigest(policy) || !dirDigest(challenge) ||
		now.IsZero() || json.Unmarshal(raw, &env) != nil {
		return DirExclusion{}, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Version != DirExclusionVersion || s.PolicySHA256 != policy ||
		(policyGeneration > 0 && s.PolicyGeneration != policyGeneration) ||
		s.Challenge != challenge || !dirDigest(s.AllocationSHA256) || !dirDigest(s.PathsSHA256) ||
		!validDirRetirementTime(s.ObservedAt, s.ObservedAt, s.ExpiresAt, now) ||
		(s.OriginalSHA256 == "" && (s.DeleteClaim != "" || s.DeleteOperation != "")) ||
		(s.OriginalSHA256 != "" && (!dirDigest(s.OriginalSHA256) || !dirDigest(s.DeleteClaim) || !dirUUID(s.DeleteOperation))) ||
		!validDirSignature(DirExclusionVersion+"\x00", env.Signature, s, key) {
		return DirExclusion{}, ErrDirCustody
	}
	return DirExclusion{statement: s}, nil
}

func (e DirExclusion) PolicyGeneration() uint64 { return e.statement.PolicyGeneration }

func (e DirExclusion) CoversLease(a DirAllocation, pathsSHA, challenge string, now time.Time) bool {
	return e.statement.OriginalSHA256 == "" && e.coversAllocation(a, pathsSHA, challenge, now)
}

func (e DirExclusion) coversAllocation(a DirAllocation, pathsSHA, challenge string, now time.Time) bool {
	s := e.statement
	return a.Valid() && s.Version == DirExclusionVersion && s.AllocationSHA256 == a.Digest() && s.PathsSHA256 == pathsSHA &&
		s.Challenge == challenge && !now.Before(s.ObservedAt) && now.Before(s.ExpiresAt)
}

func (e DirExclusion) CoversRetirement(i DirIncarnation, pathsSHA string, process DirProcessRetirement, now time.Time) bool {
	s := e.statement
	return i.Valid() && s.OriginalSHA256 == i.Digest() && s.OriginalSHA256 == process.OriginalSHA256 &&
		s.DeleteClaim == process.DeleteClaim && s.DeleteOperation == process.DeleteOperation &&
		e.coversAllocation(i.PreStart.Allocation, pathsSHA, process.Challenge, now)
}
