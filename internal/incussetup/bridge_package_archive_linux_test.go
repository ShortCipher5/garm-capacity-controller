//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"strings"

	"crypto/sha256"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func bridgePackageFixture(t *testing.T, data []byte, differentSigner bool, suiteExpiry ...string) VerifiedBridgeDependencyInput {
	t.Helper()
	raw, pin := verifiedBridgeDocument(t, func(d map[string]any) {
		p := d["packages"].([]map[string]any)[0]
		p["size"], p["sha256"] = len(data), fmt.Sprintf("%x", sha256.Sum256(data))
		// Stable suites omit expiry; the inspection is still bounded.
		if len(suiteExpiry) > 0 {
			d["valid_until"] = suiteExpiry[0]
		}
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

func bridgePackageReviewFixture(t *testing.T, input VerifiedBridgeDependencyInput, nonce string) BridgeDependencyReview {
	t.Helper()
	key := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	target := Target{Address: "192.0.2.20", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(key())), AdminFingerprint: ssh.FingerprintSHA256(key())}
	r, err := target.inspectBridgeDependencyReview(t.Context(), "fixture", input, verifiedBridgeNow,
		func(context.Context) (Report, error) {
			no := false
			return Report{State: "pristine_missing_dnsmasq", Outcome: "observed", Version: "6.0.4",
				Nonce: nonce, Certificate: strings.Repeat("b", 64), NativeArchitecture: "amd64", Eligible: &no}, nil
		})
	if err != nil {
		t.Fatal(err)
	}
	return r
}

type bridgePackageFixtureDeadline struct {
	context.Context
	at time.Time
}

func (c bridgePackageFixtureDeadline) Deadline() (time.Time, bool) { return c.at, true }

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
	review := bridgePackageReviewFixture(t, in, strings.Repeat("a", 64))
	if _, e := src.Seek(17, io.SeekStart); e != nil {
		t.Fatal(e)
	}
	held, e := stageBridgePackageArchiveAt(t.Context(), src, review, verifiedBridgeNow)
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
	f, e := held.takeAt(t.Context(), review, verifiedBridgeNow)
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
	if f, e := copyOfHeld.takeAt(t.Context(), review, verifiedBridgeNow); f != nil || e == nil {
		t.Fatal("rewound single-owner candidate")
	}
}

func TestBridgePackageArchivePreviewRequiresCurrentExactBytes(t *testing.T) {
	data := []byte("reviewed synthetic archive")
	_, path := bridgePackageSource(t, data)
	review := bridgePackageReviewFixture(t, bridgePackageFixture(t, data, false), strings.Repeat("a", 64))
	ctx := t.Context()

	check := func(path string, verified bool) {
		t.Helper()
		got := review.verifyLocalArchiveAt(ctx, path, verifiedBridgeNow)
		preview, ok := got.previewAt(verifiedBridgeNow())
		if !ok || preview.ArchiveVerified != verified || !preview.PackageStateInspectionRequired || preview.Applied {
			t.Fatalf("unexpected archive preview: %+v", preview)
		}
	}
	check(path, true)
	link := filepath.Join(filepath.Dir(path), "alternate")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	check(link, false)
	if err := os.WriteFile(path, bytes.Repeat([]byte("X"), len(data)), 0600); err != nil {
		t.Fatal(err)
	}
	check(path, false)
}

func TestBridgePackageArchiveRefusesDriftAndStaleHandoff(t *testing.T) {
	data := []byte("synthetic")
	source, path := bridgePackageSource(t, data)
	in := bridgePackageFixture(t, data, false)
	review := bridgePackageReviewFixture(t, in, strings.Repeat("a", 64))
	mismatch, wrongSize := review, review
	mismatch.input = bridgePackageFixture(t, []byte("different"), false)
	wrongSize.input = bridgePackageFixture(t, []byte("short"), false)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	writer, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	clockAt := func(at time.Time) func() time.Time { return func() time.Time { return at } }
	for _, c := range []struct {
		name   string
		ctx    context.Context
		source *os.File
		review BridgeDependencyReview
		now    func() time.Time
	}{
		{"digest", t.Context(), source, mismatch, verifiedBridgeNow},
		{"size", t.Context(), source, wrongSize, verifiedBridgeNow},
		{"writable", t.Context(), writer, review, verifiedBridgeNow},
		{"canceled", ctx, source, review, verifiedBridgeNow},
		{"no review", t.Context(), source, BridgeDependencyReview{}, verifiedBridgeNow},
		{"expired stable metadata inspection", t.Context(), source, review, clockAt(review.expiry)},
		{"rollback during copy", t.Context(), source, review, func() func() time.Time {
			i := 0
			return func() time.Time { i++; return verifiedBridgeNow().Add(-time.Duration(i-1) * time.Nanosecond) }
		}()},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := stageBridgePackageArchiveAt(c.ctx, c.source, c.review, c.now)
			if err == nil || got.state != nil {
				_ = got.close()
				t.Fatal("accepted unqualified package source")
			}
		})
	}

	differentEvidence, differentAttempt, differentHost, differentLease := review, review, review, review
	differentEvidence.input = bridgePackageFixture(t, data, true)
	differentAttempt.host.ObservationNonce = strings.Repeat("c", 64)
	differentHost.host.Daemon.CertificateSHA256 = strings.Repeat("d", 64)
	differentLease.expiry = review.expiry.Add(-time.Second)
	soon := bridgePackageReviewFixture(t, bridgePackageFixture(t, data, false, "2026-12-03T06:30:01Z"), strings.Repeat("e", 64))
	t.Run("suite expiry earlier than default inspection", func(t *testing.T) {
		expiry := verifiedBridgeNow().Add(time.Second)
		if !soon.expiry.Equal(expiry) {
			t.Fatal("fixture lease did not clip to suite")
		}
		h, e := stageBridgePackageArchiveAt(t.Context(), source, soon, verifiedBridgeNow)
		if e != nil {
			t.Fatal(e)
		}
		defer h.close()
		if f, e := h.takeAt(t.Context(), soon, clockAt(expiry)); e == nil || f != nil {
			t.Fatal("accepted at signed suite expiry")
		}
	})
	now := verifiedBridgeNow()
	stageDeadline := bridgePackageFixtureDeadline{t.Context(), now.Add(time.Second)}
	takeDeadline := bridgePackageFixtureDeadline{t.Context(), now.Add(2 * time.Second)}
	for _, c := range []struct {
		name              string
		expected          BridgeDependencyReview
		now               time.Time
		stageCtx, takeCtx context.Context
	}{
		{"different reviewed evidence with equal row", differentEvidence, now, t.Context(), t.Context()},
		{"different attempt with equal reviewed evidence", differentAttempt, now, t.Context(), t.Context()},
		{"foreign physical host", differentHost, now, t.Context(), t.Context()},
		{"different lease with same nonce", differentLease, now, t.Context(), t.Context()},
		{"exact inspection expiry with stable suite", review, review.expiry, t.Context(), t.Context()},
		{"rollback after stage", review, now.Add(-time.Nanosecond), t.Context(), t.Context()},
		{"exact original inherited deadline", review, stageDeadline.at, stageDeadline, t.Context()},
		{"exact current inherited deadline", review, takeDeadline.at, t.Context(), takeDeadline},
		{"current context canceled", review, now, t.Context(), ctx},
	} {
		t.Run(c.name, func(t *testing.T) {
			h, e := stageBridgePackageArchiveAt(c.stageCtx, source, review, verifiedBridgeNow)
			if e != nil {
				t.Fatal(e)
			}
			alias := h
			if f, e := h.takeAt(c.takeCtx, c.expected, clockAt(c.now)); e == nil || f != nil {
				t.Fatal("accepted wrong handoff")
			}
			if f, e := alias.takeAt(t.Context(), review, verifiedBridgeNow); e == nil || f != nil {
				t.Fatal("refusal did not burn aliases")
			}
		})
	}
}

func TestBridgePackageArchiveBurnsWhenOriginCancelsAfterStaging(t *testing.T) {
	data := []byte("synthetic origin cancellation")
	source, _ := bridgePackageSource(t, data)
	input := bridgePackageFixture(t, data, false)
	review := bridgePackageReviewFixture(t, input, strings.Repeat("a", 64))
	origin, cancel := context.WithCancel(t.Context())
	defer cancel()
	held, err := stageBridgePackageArchiveAt(origin, source, review, verifiedBridgeNow)
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	alias := held
	cancel()
	unrelated, cancelLater := context.WithCancel(t.Context())
	defer cancelLater()
	if f, err := held.takeAt(unrelated, review, verifiedBridgeNow); f != nil || err == nil {
		t.Fatal("new context bypassed originating cancellation")
	}
	if f, err := alias.takeAt(unrelated, review, verifiedBridgeNow); f != nil || err == nil {
		t.Fatal("origin refusal did not burn all aliases")
	}
}
