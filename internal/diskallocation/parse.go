package diskallocation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"strings"
)

// MaxBody bounds one receipt on the wire. The producer's canonical encoding
// of a complete receipt is far smaller; readers must cap the body (for
// example with io.LimitReader(MaxBody+1)) before calling Parse, and Parse
// re-checks the bound before decoding.
const MaxBody = 4096

// Parse strictly decodes one canonical receipt body for the caller's
// independently supplied host and reservation key. It accepts only the
// producer's exact encoding: one JSON object in field order with a single
// trailing newline. Malformed or noncanonical encodings, missing or zero
// identity fields, unknown or duplicate fields, trailing data and bodies
// over MaxBody are all rejected, as is any receipt for a different host or
// reservation than the caller's. The version must be the one qualified
// Incus release.
//
// A parsed receipt is only a well-formed projection. It is not proof of
// custody, authorization or freshness: the caller must separately
// authenticate the transport that carried the body and own all lease,
// nonce and freshness checks.
func Parse(raw []byte, host, reservation string) (Receipt, bool) {
	var none Receipt
	if len(raw) == 0 || len(raw) > MaxBody || !validName(host) || !Hash(reservation) {
		return none, false
	}
	var v Receipt
	if json.Unmarshal(raw, &v) != nil {
		return none, false
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return none, false
	}
	if v.Host != host || v.Reservation != reservation ||
		!validUUID(v.Operation) || !validUUID(v.StockInstance) || !validUUID(v.UUID) ||
		!validUUID(v.Generation) || !validUUID(v.Controller) || !validUUID(v.Pool) ||
		!validName(v.Project) || !validName(v.Instance) || !validName(v.Server) ||
		!Hash(v.ServerSPKI) || v.Version != "6.0.4" || v.Created.IsZero() {
		return none, false
	}
	return v, true
}

func validUUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	compact := strings.ReplaceAll(s, "-", "")
	b, err := hex.DecodeString(compact)
	if err != nil || len(b) != 16 || hex.EncodeToString(b) != compact {
		return false
	}
	for _, n := range b {
		if n != 0 {
			return true
		}
	}
	return false
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !(r == '-' && i > 0) {
			return false
		}
	}
	return true
}
