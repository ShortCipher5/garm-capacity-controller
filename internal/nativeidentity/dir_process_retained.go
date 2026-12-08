package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirRetainedProcessVersion = "garm-native-dir-retained-execution-terminal/v1"

type DirRetainedProcess struct {
	Version        string    `json:"version"`
	OriginalSHA256 string    `json:"original_sha256"`
	DeleteClaim    string    `json:"delete_claim"`
	DeleteID       string    `json:"delete_id"`
	CompletedAt    time.Time `json:"completed_at"`
}

func (s DirRetainedProcess) TerminalRecord() string {
	return dirCommitment(DirRetainedProcessVersion, s)
}

type DirRetainedProcessEnvelope struct {
	Statement DirRetainedProcess `json:"statement"`
	Signature string             `json:"signature"`
}

// VerifyDirRetainedProcess verifies the owner's immutable positive observation.
// This does not assert a current owner epoch or permit release by itself.
func VerifyDirRetainedProcess(raw []byte, key ed25519.PublicKey, original DirIncarnation, claim, operation string, now time.Time) (DirRetainedProcess, error) {
	var empty DirRetainedProcess
	var env DirRetainedProcessEnvelope
	if len(raw) == 0 || len(raw) > 4096 || !original.Valid() || !dirDigest(claim) || !dirUUID(operation) ||
		operation == original.StartOperation || operation == original.PreStart.CreateOperation ||
		now.IsZero() || json.Unmarshal(raw, &env) != nil {
		return empty, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Version != DirRetainedProcessVersion ||
		s.OriginalSHA256 != original.Digest() || s.DeleteClaim != claim || s.DeleteID != operation ||
		s.CompletedAt.IsZero() || s.CompletedAt.Location() != time.UTC || now.Before(s.CompletedAt) ||
		!validDirSignature(DirRetainedProcessVersion+"\x00", env.Signature, s, key) {
		return empty, ErrDirCustody
	}
	return s, nil
}
