package enrolledmonitoring

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"time"
)

// MaxPressureReviewReplyBytes bounds one already-held signed response. The
// future transport must enforce its own read/cancellation bound independently.
const MaxPressureReviewReplyBytes = 512

// AcceptPressureReviewReplies submits replies for the exact server-held
// challenge. Enrollment and observer replies must have been obtained from
// their independently reviewed issuers. No key, scope, or timestamp becomes
// trusted simply because it appears in JSON. Accept still verifies signatures
// with the projection's independent keys and consumes the challenge once.
func (p *Projection) AcceptPressureReviewReplies(challenge Challenge, enrollmentReply, observerReply []byte) error {
	if p == nil || !validPressureObserver(p.config.Observer, p.config.Enrollment) ||
		challenge.Observer != p.config.Observer || challenge.Enrollment != p.config.Enrollment ||
		challenge.Nonce == ([32]byte{}) {
		return ErrUnavailable
	}
	nonce := hex.EncodeToString(challenge.Nonce[:])
	enrollment, ok := decodePressureReviewReply(enrollmentReply, EnrollmentReviewer, nonce)
	if !ok {
		return ErrUnavailable
	}
	observer, ok := decodePressureReviewReply(observerReply, ObserverReviewer, nonce)
	if !ok {
		return ErrUnavailable
	}
	return p.Accept(challenge, enrollment, observer)
}

// Exact v1 object: {"role":"...","nonce":"<lowercase hex>",
// "observed_at":"<canonical UTC RFC3339Nano>","signature":"<standard base64>"}.
// The echoed nonce accelerates mismatch refusal; signed challenge binding is
// supplied solely by the signature and the exact pending Projection challenge.
func decodePressureReviewReply(raw []byte, role ReviewRole, nonce string) (Attestation, bool) {
	if len(raw) == 0 || len(raw) > MaxPressureReviewReplyBytes {
		return Attestation{}, false
	}
	for _, c := range raw {
		// The protocol's literals need no escapes or non-ASCII aliases.
		if (c < 0x20 && c != '\t' && c != '\n' && c != '\r') || c > 0x7e || c == '\\' {
			return Attestation{}, false
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return Attestation{}, false
	}
	fields := make(map[string]string, 4)
	for d.More() {
		key, err := d.Token()
		name, ok := key.(string)
		if err != nil || !ok {
			return Attestation{}, false
		}
		switch name {
		case "role", "nonce", "observed_at", "signature":
		default:
			return Attestation{}, false
		}
		if _, duplicate := fields[name]; duplicate {
			return Attestation{}, false
		}
		value, err := d.Token()
		field, ok := value.(string)
		if err != nil || !ok {
			return Attestation{}, false
		}
		fields[name] = field
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF ||
		len(fields) != 4 || fields["role"] != string(role) || fields["nonce"] != nonce {
		return Attestation{}, false
	}
	stamp := fields["observed_at"]
	observed, err := time.Parse(time.RFC3339Nano, stamp)
	if err != nil || observed.UTC().Format(time.RFC3339Nano) != stamp {
		return Attestation{}, false
	}
	encoded := fields["signature"]
	if len(encoded) != base64.StdEncoding.EncodedLen(ed25519.SignatureSize) {
		return Attestation{}, false
	}
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	if err != nil || len(signature) != ed25519.SignatureSize || base64.StdEncoding.EncodeToString(signature) != encoded {
		return Attestation{}, false
	}
	return Attestation{Observed: observed.UTC(), Signature: signature}, true
}
