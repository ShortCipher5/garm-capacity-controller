//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"net/http"
)

const retirementReadyRoute = "/v1/retirement-reader-ready"

type retirementReady struct {
	Binding    Binding
	Generation string
	Nonce      string
}

func serveRetirementReady(w http.ResponseWriter, r *http.Request, s *Store, e RetirementEnrollment, heads RetirementHeadAuthority, dir string) {
	var probe retirementReady
	if !retirementBody(r.Body, &probe) || probe.Binding != e.Binding || probe.Generation != e.OwnerGeneration || !digest(probe.Nonce) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel, alive := cut(r.Context())
	defer cancel()
	if !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	d, err := retirementReceiptDirectory(dir)
	if err != nil || d.Close() != nil || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	before, err := heads.CurrentRetirementHead(ctx, e.Binding, e.OwnerGeneration)
	if err != nil || !before.valid() || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	published, err := s.Published(ctx)
	if err != nil || published != before || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	after, err := heads.CurrentRetirementHead(ctx, e.Binding, e.OwnerGeneration)
	if err != nil || after != before || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	out, err := json.Marshal(probe)
	if err != nil || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// VerifyReady proves the exact enrolled read-only role reaches the durable
// retirement service whose journal agrees with a separately held current head.
// It does not expose a checkpoint to adopt, prove the native owner is armed,
// grant mutation authority, or replace per-operation evidence.
func (r *RetirementReceiptReader) VerifyReady(ctx context.Context) error {
	if r == nil || r.inner == nil || !r.enrolled.valid() {
		return ErrUnavailable
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return ErrUnavailable
	}
	in := retirementReady{Binding: r.enrolled.Binding, Generation: r.enrolled.OwnerGeneration, Nonce: hex.EncodeToString(nonce[:])}
	data, err := json.Marshal(in)
	if err != nil {
		return ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.inner.conf.Endpoint+retirementReadyRoute, bytes.NewReader(data))
	if err != nil {
		return ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, err := r.inner.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if !alive() || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength > maxReply ||
		!keyEqual(r.inner.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return ErrConflict
	}
	var out retirementReady
	if !retirementBody(res.Body, &out) || !alive() || out != in {
		return ErrConflict
	}
	return nil
}

// SeparateRoleKeys rejects using any retirement role as another service role.
func (r *RetirementReceiptReader) SeparateRoleKeys(leaves ...*x509.Certificate) bool {
	if r == nil || r.inner == nil || !r.inner.SeparateRoleKeys(leaves...) {
		return false
	}
	for _, leaf := range leaves {
		if keyEqual(r.enrolled.OwnerSPKISHA256, CheckpointKey(leaf)) {
			return false
		}
	}
	return true
}

// SameEnrollment is exact configuration equivalence, not a readiness check.
func (r *RetirementReceiptReader) SameEnrollment(other *RetirementReceiptReader) bool {
	if r == nil || other == nil || r.inner == nil || other.inner == nil ||
		r.inner.http == nil || other.inner.http == nil ||
		r.enrolled != other.enrolled || r.inner.conf != other.inner.conf || r.inner.clientKey != other.inner.clientKey {
		return false
	}
	a, aOK := r.inner.http.Transport.(*http.Transport)
	b, bOK := other.inner.http.Transport.(*http.Transport)
	return aOK && bOK && a != nil && b != nil && a.TLSClientConfig != nil && b.TLSClientConfig != nil &&
		a.TLSClientConfig.RootCAs != nil && b.TLSClientConfig.RootCAs != nil &&
		a.TLSClientConfig.RootCAs.Equal(b.TLSClientConfig.RootCAs)
}
