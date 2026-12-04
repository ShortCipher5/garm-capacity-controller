//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func bridgePackageFixture(t *testing.T, data []byte, differentSigner bool) VerifiedBridgeDependencyInput {
	t.Helper()
	raw, pin := verifiedBridgeDocument(t, func(d map[string]any) {
		p := d["packages"].([]map[string]any)[0]
		p["size"], p["sha256"] = len(data), fmt.Sprintf("%x", sha256.Sum256(data))
		d["valid_until"] = "2026-12-03T06:35:00Z"
		if differentSigner {
			d["verified_signer_fingerprints"] = []string{"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}
		}
	})
	in, e := DecodeVerifiedBridgeDependencyInput(raw, pin, verifiedBridgeNow())
	if e != nil {
		t.Fatal(e)
	}
	return in
}

func bridgePackageSource(t *testing.T, data []byte) (*os.File, string) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.deb")
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(path)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f, path
}

func TestBridgePackageArchiveSealsExactReviewedBytes(t *testing.T) {
	data := bytes.Repeat([]byte("fixture synthetic .deb bytes "), 8192)
	src, path := bridgePackageSource(t, data)
	in := bridgePackageFixture(t, data, false)
	if _, e := src.Seek(17, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	held, e := stageBridgePackageArchive(t.Context(), src, in, verifiedBridgeNow)
	if e != nil {
		t.Fatal(e)
	}
	defer held.close()
	if off, e := src.Seek(0, io.SeekCurrent); e != nil || off != 17 {
		t.Fatalf("source offset changed: %d %v", off, e)
	}
	if e := os.WriteFile(path, bytes.Repeat([]byte("x"), len(data)), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Remove(path); e != nil {
		t.Fatal(e)
	}
	copyOfHeld := held
	f, e := held.take(in, verifiedBridgeNow())
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	got, e := io.ReadAll(f)
	if e != nil || !bytes.Equal(got, data) {
		t.Fatalf("sealed bytes changed: %v", e)
	}
	if _, e = f.WriteAt([]byte("x"), 0); e == nil {
		t.Fatal("held reader was writable")
	}
	if f, e := copyOfHeld.take(in, verifiedBridgeNow()); f != nil || e == nil {
		t.Fatal("rewound single-owner candidate")
	}
}

func TestBridgePackageArchiveRefusesDriftAndStaleHandoff(t *testing.T) {
	data := []byte("synthetic")
	source, path := bridgePackageSource(t, data)
	in := bridgePackageFixture(t, data, false)
	mismatch := bridgePackageFixture(t, []byte("different"), false)
	wrongSize := bridgePackageFixture(t, []byte("short"), false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	writer, e := os.OpenFile(path, os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer writer.Close()
	for _, c := range []struct {
		name   string
		ctx    context.Context
		source *os.File
		input  VerifiedBridgeDependencyInput
		now    func() time.Time
	}{
		{"digest", t.Context(), source, mismatch, verifiedBridgeNow},
		{"size", t.Context(), source, wrongSize, verifiedBridgeNow},
		{"writable", t.Context(), writer, in, verifiedBridgeNow},
		{"canceled", ctx, source, in, verifiedBridgeNow},
		{"no review", t.Context(), source, VerifiedBridgeDependencyInput{}, verifiedBridgeNow},
		{"rollback during copy", t.Context(), source, in, func() func() time.Time {
			i := 0
			return func() time.Time { i++; return verifiedBridgeNow().Add(-time.Duration(i) * time.Nanosecond) }
		}()},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, e := stageBridgePackageArchive(c.ctx, c.source, c.input, c.now)
			if e == nil || got.state != nil {
				_ = got.close()
				t.Fatal("accepted unqualified package source")
			}
		})
	}
	for _, c := range []struct {
		name     string
		expected VerifiedBridgeDependencyInput
		now      time.Time
	}{
		{"different reviewed evidence with equal row", bridgePackageFixture(t, data, true), verifiedBridgeNow()},
		{"exact expiry", in, verifiedBridgeNow().Add(5 * time.Minute)},
		{"rollback after stage", in, verifiedBridgeNow().Add(-time.Nanosecond)},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, e := stageBridgePackageArchive(t.Context(), source, in, verifiedBridgeNow)
			if e != nil {
				t.Fatal(e)
			}
			alias := h
			if f, e := h.take(c.expected, c.now); e == nil || f != nil {
				t.Fatal("accepted wrong handoff")
			}
			if f, e := alias.take(in, verifiedBridgeNow()); e == nil || f != nil {
				t.Fatal("refusal did not burn aliases")
			}
		})
	}
}
