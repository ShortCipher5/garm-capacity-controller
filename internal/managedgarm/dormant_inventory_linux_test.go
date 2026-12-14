//go:build linux

package managedgarm

import (
	"net/http"
	"testing"
)

func TestDormantStockRejectsPaginationHeaders(t *testing.T) {
	if !dormantCollectionHeaders(http.Header{"Content-Type": {"application/json"}}) {
		t.Fatal("stock response refused")
	}
	for _, key := range []string{"Link", "Content-Range", "X-Next-Page", "X-Continuation", "X-Cursor", "X-Total-Count", "X-Has-More"} {
		if dormantCollectionHeaders(http.Header{key: {"next"}}) {
			t.Errorf("accepted %s", key)
		}
	}
}
