//go:build linux

package nativeapi

import (
	"context"
	"errors"
	"os"
	"testing"
)

func TestGuestCounterWorkloadRefusesUnretainedScope(t *testing.T) {
	root, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	for _, tc := range []struct {
		guest GuestIncarnation
		root  *os.File
		ctx   context.Context
	}{
		{GuestIncarnation{}, root, context.Background()},
		{GuestIncarnation{client: &Client{}, resource: "00112233-4455-6677-8899-aabbccddeeff"}, root, context.Background()},
		{GuestIncarnation{}, nil, context.Background()},
		{GuestIncarnation{}, root, canceled},
		{GuestIncarnation{}, root, nil},
	} {
		w, err := tc.guest.ObserveCounterWorkload(tc.ctx, tc.root)
		if !errors.Is(err, ErrNative) || w.ResourceID() != "" || w.Current() || w.DaemonIdentity().Valid() {
			t.Fatal("unretained scope yielded authenticated counter identity")
		}
		if pid, f, err := w.OpenWorkload(context.Background()); pid != 0 || f != nil || !errors.Is(err, ErrNative) {
			t.Fatal("unretained scope exposed a descriptor")
		}
	}
}
