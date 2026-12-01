//go:build linux

package incusownerjournal

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/historyattestation"
)

// ExportHistory signs only a measured native owner head, never a caller's
// cursor. The installed caller must supply verifier pins, an independently
// held owner-only key and the exact owner journal; no runtime or endpoint
// currently constructs that authority.
func ExportHistory(ctx context.Context, path string, pins historyattestation.Pins, key ed25519.PrivateKey) (historyattestation.Signed, error) {
	if ctx == nil || ctx.Err() != nil || pins.Challenge == ([32]byte{}) || len(key) != ed25519.PrivateKeySize {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	got, err := ObserveHistory(ctx, path, hex.EncodeToString(pins.Scope[:]), hex.EncodeToString(pins.Lineage[:]), nil)
	if err != nil || ctx.Err() != nil {
		return historyattestation.Signed{}, historyattestation.ErrAttestation
	}
	return historyattestation.Sign(historyattestation.Owner, pins, historyattestation.Head{Generation: got.Generation, Digest: got.Digest}, key)
}
