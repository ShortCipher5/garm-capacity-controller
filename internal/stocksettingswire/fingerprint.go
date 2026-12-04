// Package stocksettingswire implements the common stock management snapshot
// digest; it does not authorize mutations or establish an upstream revision.
package stocksettingswire

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
)

// Fingerprint excludes runtime children and preserves the existing encoding
// of all settings (including fields not shown in the controller UI). Callers
// must supply fields from independently authenticated, strict JSON decoding.
func Fingerprint(fields map[string]json.RawMessage) string {
	settings := map[string]json.RawMessage{}
	for k, v := range fields {
		if k != "instances" && k != "pool" && k != "events" {
			settings[k] = v
		}
	}
	encoded, _ := json.Marshal(settings)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}
