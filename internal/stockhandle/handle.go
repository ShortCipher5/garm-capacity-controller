// Package stockhandle defines opaque identifiers for original stock runner
// operations. A handle is an index, not a credential or an authorization.
package stockhandle

import (
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strings"
)

const prefix = "garm-orig-v1."
const size = 32

var ErrInvalid = errors.New("invalid original stock runner handle")
var encoding = base64.RawURLEncoding.Strict()

// Handle is comparable. Its zero value is invalid.
type Handle struct {
	id [size]byte
}

// New creates a random identifier. The caller must commit its exact original
// operation and scope to the durable store before returning it to stock GARM.
func New() (Handle, error) {
	for {
		var h Handle
		if _, err := rand.Read(h.id[:]); err != nil {
			return Handle{}, err
		}
		if h != (Handle{}) {
			return h, nil
		}
	}
}

// Parse accepts only the canonical current handle format, never a legacy
// runner name. Success says nothing about scope, custody, or permission.
func Parse(s string) (Handle, error) {
	if len(s) != len(prefix)+encoding.EncodedLen(size) || !strings.HasPrefix(s, prefix) {
		return Handle{}, ErrInvalid
	}
	var h Handle
	n, err := encoding.Decode(h.id[:], []byte(s[len(prefix):]))
	if err != nil || n != size || h == (Handle{}) || h.String() != s {
		return Handle{}, ErrInvalid
	}
	return h, nil
}

// String returns the canonical wire form, or an empty string for zero.
func (h Handle) String() string {
	if h == (Handle{}) {
		return ""
	}
	return prefix + encoding.EncodeToString(h.id[:])
}
