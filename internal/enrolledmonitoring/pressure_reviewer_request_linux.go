package enrolledmonitoring

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"time"
)

// MaxPressureReviewRequestBytes bounds the fixed request, including LF.
const MaxPressureReviewRequestBytes = 2048

// The v1 wire embeds the Challenge's existing signing identity fields. The
// top-level role, version and canonical representation are transport framing,
// not a signed assertion or permission for an issuer to sign.
type pressureReviewRequest struct {
	Version int        `json:"version"`
	Role    ReviewRole `json:"role"`
	Nonce   string     `json:"nonce"`
	// Decimal text avoids losing a uint64 when inspecting JSON.
	Generation uint64     `json:"generation,string"`
	Issued     time.Time  `json:"issued_at"`
	Expires    time.Time  `json:"expires_at"`
	Enrollment Enrollment `json:"enrollment"`
	Observer   Observer   `json:"observer"`
}

func encodePressureReviewRequest(role ReviewRole, c Challenge) ([]byte, error) {
	// Validate the existing domain, scope and exact challenge window without
	// inventing an observation time or accepting any authorization from it.
	if _, err := PressureAttestationMessage(role, c, c.Issued); err != nil {
		return nil, ErrUnavailable
	}
	wire := pressureReviewRequest{
		Version: 1, Role: role, Nonce: hex.EncodeToString(c.Nonce[:]), Generation: c.Generation,
		Issued: c.Issued.UTC(), Expires: c.Expires.UTC(), Enrollment: c.Enrollment, Observer: c.Observer,
	}
	raw, err := json.Marshal(wire)
	if err != nil || len(raw) >= MaxPressureReviewRequestBytes {
		return nil, ErrUnavailable
	}
	return append(raw, '\n'), nil
}

// DecodePressureReviewRequest is for a separately authenticated fixed-role
// endpoint. It checks bounded canonical framing, not peer identity, request
// freshness, authorization, source observation or authority to sign.
func DecodePressureReviewRequest(raw []byte, role ReviewRole) (Challenge, error) {
	var none Challenge
	var wire pressureReviewRequest
	if len(raw) == 0 || len(raw) > MaxPressureReviewRequestBytes || json.Unmarshal(raw, &wire) != nil ||
		wire.Version != 1 || wire.Role != role || len(wire.Nonce) != 64 {
		return none, ErrUnavailable
	}
	var nonce [32]byte
	if n, err := hex.Decode(nonce[:], []byte(wire.Nonce)); err != nil || n != len(nonce) {
		return none, ErrUnavailable
	}
	c := Challenge{Nonce: nonce, Generation: wire.Generation, Issued: wire.Issued, Expires: wire.Expires,
		Enrollment: wire.Enrollment, Observer: wire.Observer}
	canonical, err := encodePressureReviewRequest(role, c)
	// Exact round-trip bytes reject aliases, unknown/duplicate fields, extra
	// records, alternative timestamps and alternative integer spellings.
	if err != nil || !bytes.Equal(raw, canonical) {
		return none, ErrUnavailable
	}
	return c, nil
}
