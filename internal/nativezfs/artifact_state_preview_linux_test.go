//go:build linux

package nativezfs

import (
	"context"
	"testing"
)

func TestOpenHeldStateForProvisioningPreviewRefusesUnissuedRoot(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, ctx := range []context.Context{nil, canceled, context.Background()} {
		root, state, err := (HostArtifactRoot{}).OpenHeldStateForProvisioningPreview(ctx)
		if err != ErrRefused || root != nil || state != nil {
			t.Fatal("unissued artifact root supplied descriptors")
		}
	}
}
