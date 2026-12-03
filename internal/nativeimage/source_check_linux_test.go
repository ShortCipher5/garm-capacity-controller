//go:build linux

package nativeimage

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestCheckSourceRequiresExactCanonicalReviewedManifest(t *testing.T) {
	m := fixture()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	bad := fixture()
	delete(bad.Files, required[0])
	incomplete, err := json.Marshal(bad)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct {
		name string
		raw  []byte
		pin  string
	}{
		{"no independent pin", raw, ""},
		{"different pin", raw, strings.Repeat("f", 64)},
		{"incomplete pin set", incomplete, bad.Digest()},
		{"noncanonical form", append(append([]byte{}, raw...), '\n'), m.Digest()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := checkSource(context.Background(), tt.raw, tt.pin, func(Manifest) error {
				t.Fatal("unreviewed or invalid manifest reached inventory inspection")
				return nil
			})
			if err != ErrImage || got != (SourceCheck{}) {
				t.Fatalf("expected refusal, got %+v, %v", got, err)
			}
		})
	}
}

func TestCheckSourceInventoryOnly(t *testing.T) {
	m := fixture()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	got, err := checkSource(ctx, raw, m.Digest(), func(input Manifest) error {
		if input.Digest() != m.Digest() {
			t.Fatal("inspector received a different manifest")
		}
		return nil
	})
	if err != nil || got != (SourceCheck{ManifestSHA256: m.Digest(), SourceInventoryMatched: true}) {
		t.Fatalf("expected inventory-only evidence, got %+v, %v", got, err)
	}
	got, err = checkSource(ctx, raw, m.Digest(), func(Manifest) error { return errors.New("candidate bytes differ") })
	if err != ErrImage || got != (SourceCheck{}) {
		t.Fatalf("expected inventory refusal, got %+v, %v", got, err)
	}
	got, err = checkSource(ctx, raw, m.Digest(), func(Manifest) error {
		cancel()
		return nil
	})
	if err != ErrImage || got != (SourceCheck{}) {
		t.Fatalf("expected cancelled inspection refusal, got %+v, %v", got, err)
	}
}
