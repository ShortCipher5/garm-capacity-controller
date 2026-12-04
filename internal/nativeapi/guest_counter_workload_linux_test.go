//go:build linux

package nativeapi

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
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
		if !errors.Is(err, ErrNative) || w.ResourceID() != "" || w.PolicyDigest() != "" || w.Current() || w.CurrentFor(tc.guest.client, tc.guest) || w.DaemonIdentity().Valid() {
			t.Fatal("unretained scope yielded authenticated counter identity")
		}
		if pid, f, err := w.OpenWorkload(context.Background()); pid != 0 || f != nil || !errors.Is(err, ErrNative) {
			t.Fatal("unretained scope exposed a descriptor")
		}
	}
}

func TestGuestCounterWorkloadRequiresOriginalScopedOwner(t *testing.T) {
	digest := strings.Repeat("1", 64)
	domain := strings.Repeat("2", 64)
	daemon := Identity{
		domain: domain, key: strings.Repeat("3", 64), origin: strings.Repeat("4", 64),
		scope: strings.Repeat("5", 64), server: "capsule", version: NativeVersion,
		observed: time.Unix(1, 0).UTC(),
	}
	policy := Policy{spec: PolicySpec{DomainID: domain}, digest: digest}
	capsule := &nativecapsule.Running{}
	original := &Client{capsule: capsule, policy: policy, identity: daemon}
	other := &Client{capsule: capsule, policy: policy, identity: daemon}
	g := GuestIncarnation{client: original, resource: "00112233-4455-6677-8899-aabbccddeeff", name: "guest-a", policy: digest}
	w := GuestCounterWorkload{original: g, policy: digest, daemon: daemon}
	if w.PolicyDigest() != digest || !w.matchesRetainedGuest(original, g) {
		t.Fatal("exact retained scope did not match")
	}
	// A matching synthetic scope must not imply current kernel custody.
	if w.CurrentFor(original, g) {
		t.Fatal("metadata without a kernel witness appeared current")
	}
	moved := g
	moved.client = other
	replaced := g
	replaced.resource = "10112233-4455-6677-8899-aabbccddeeff"
	changedPolicy := g
	changedPolicy.policy = strings.Repeat("6", 64)
	for _, tc := range []struct {
		client *Client
		guest  GuestIncarnation
	}{
		{nil, g}, {other, g}, {other, moved}, {original, replaced}, {original, changedPolicy},
	} {
		if w.matchesRetainedGuest(tc.client, tc.guest) || w.CurrentFor(tc.client, tc.guest) {
			t.Fatal("different owner, resource, or policy matched the original scope")
		}
	}
	w.policy = strings.Repeat("6", 64)
	if w.matchesRetainedGuest(original, g) {
		t.Fatal("different retained digest matched the original scope")
	}
	w.policy = digest
	w.daemon.scope = strings.Repeat("7", 64)
	if w.matchesRetainedGuest(original, g) {
		t.Fatal("different retained daemon identity matched the original scope")
	}
}
