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

const retirementHeadRoute = "/v1/retirement-head"

type retirementHeadProof struct {
	Binding    Binding
	Generation string
	Expected   Head
	Nonce      string
}

func serveRetirementHead(w http.ResponseWriter, r *http.Request, s *Store, enrolled RetirementEnrollment, heads RetirementHeadAuthority, receiptDirectory string) {
	d, err := retirementReceiptDirectory(receiptDirectory)
	if err != nil || d.Close() != nil {
		w.WriteHeader(http.StatusConflict)
		return
	}
	var in retirementHeadProof
	if !retirementBody(r.Body, &in) || !digest(in.Nonce) || in.Binding != enrolled.Binding ||
		in.Generation != enrolled.OwnerGeneration || !in.Expected.valid() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel, alive := cut(r.Context())
	defer cancel()
	first, err := heads.CurrentRetirementHead(ctx, in.Binding, in.Generation)
	if err != nil || first != in.Expected || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	journal, err := s.Published(ctx)
	if err != nil || journal != first || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	second, err := heads.CurrentRetirementHead(ctx, in.Binding, in.Generation)
	if err != nil || second != first || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	out, err := json.Marshal(in)
	if err != nil || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

func (c *RetirementClient) SeparateRoleKeys(leaves ...*x509.Certificate) bool {
	return c != nil && c.inner != nil && c.inner.SeparateRoleKeys(leaves...)
}

// VerifyCurrent confirms both independently retained heads equal the value
// supplied by the operator for this exact installed process. It does not
// discover or adopt a head, and it is not a mutation or a write reservation.
func (c *RetirementClient) VerifyCurrent(ctx context.Context, expected Head) error {
	if c == nil || c.inner == nil || expected.Epoch != c.inner.conf.ExpectedEpoch {
		return ErrConflict
	}
	return c.VerifyRetainedCurrent(ctx, expected)
}

// VerifyRetainedCurrent verifies an exact rolling head already retained by the enrolled owner; it never discovers or adopts a head.
func (c *RetirementClient) VerifyRetainedCurrent(ctx context.Context, expected Head) error {
	if c == nil || c.inner == nil || !expected.valid() || expected.Epoch < c.inner.conf.ExpectedEpoch {
		return ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return ErrUnavailable
	}
	in := retirementHeadProof{Binding: c.enrolled.Binding, Generation: c.enrolled.OwnerGeneration, Expected: expected, Nonce: hex.EncodeToString(nonce[:])}
	body, err := json.Marshal(in)
	if err != nil {
		return ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.inner.conf.Endpoint+retirementHeadRoute, bytes.NewReader(body))
	if err != nil {
		return ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, err := c.inner.http.Do(req)
	if err != nil {
		return ErrUnavailable
	}
	defer res.Body.Close()
	if !alive() || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" ||
		res.ContentLength > maxReply || !keyEqual(c.inner.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return ErrConflict
	}
	var proof retirementHeadProof
	if !retirementBody(res.Body, &proof) || !alive() || proof != in {
		return ErrConflict
	}
	return nil
}

// MatchesOwnerEnrollment checks only this client's immutable local pins.
// VerifyCurrent must separately authenticate the remote current head.
func (c *RetirementClient) MatchesOwnerEnrollment(generation, scope string) bool {
	return c != nil && c.inner != nil && digest(generation) && digest(scope) &&
		generation == c.enrolled.OwnerGeneration && scope == c.enrolled.Binding.Scope
}

// TransportPins returns the immutable public pins of this exact enrolled client.
func (c *RetirementClient) TransportPins() (RetirementEnrollment, string, string, bool) {
	if c == nil || c.inner == nil || !c.enrolled.valid() {
		return RetirementEnrollment{}, "", "", false
	}
	return c.enrolled, c.inner.conf.CustodianSPKISHA256, c.inner.conf.Endpoint, true
}
