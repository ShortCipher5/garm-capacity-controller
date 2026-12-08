package nativeidentity

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"time"
)

const DirBootstrapReceiptVersion = "garm-native-dir-bootstrap-readback/v1"

type DirBootstrapReceipt struct {
	Version        string    `json:"version"`
	PreStartSHA256 string    `json:"pre_start_sha256"`
	ClaimSHA256    string    `json:"claim_sha256"`
	DispatchSHA256 string    `json:"dispatch_sha256"`
	ManifestSHA256 string    `json:"manifest_sha256"`
	JITSHA256      string    `json:"jit_sha256"`
	CompletedAt    time.Time `json:"completed_at"`
}

type DirBootstrapReceiptEnvelope struct {
	Statement DirBootstrapReceipt `json:"statement"`
	Signature string              `json:"signature"`
}

// VerifyDirBootstrapReceipt authenticates historical read-back under the
// original owner key. The result is never current START or retirement authority.
func VerifyDirBootstrapReceipt(raw []byte, key ed25519.PublicKey, pre DirPreStart, claim, dispatch string, now time.Time) (DirBootstrapReceipt, error) {
	var env DirBootstrapReceiptEnvelope
	if !pre.Valid() || !pre.Allocation.Staged() || now.IsZero() || !dirDigest(claim) || !dirDigest(dispatch) ||
		len(raw) == 0 || len(raw) > 4096 || json.Unmarshal(raw, &env) != nil {
		return DirBootstrapReceipt{}, ErrDirCustody
	}
	canonical, err := json.Marshal(env)
	s := env.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Version != DirBootstrapReceiptVersion ||
		s.PreStartSHA256 != pre.Digest() || s.ClaimSHA256 != claim || s.DispatchSHA256 != dispatch ||
		!dirDigest(s.ManifestSHA256) || !dirDigest(s.JITSHA256) || s.ManifestSHA256 == s.JITSHA256 ||
		s.CompletedAt.IsZero() || s.CompletedAt.Location() != time.UTC || s.CompletedAt.After(now) ||
		!validDirSignature(DirBootstrapReceiptVersion+"\x00", env.Signature, s, key) {
		return DirBootstrapReceipt{}, ErrDirCustody
	}
	return s, nil
}
