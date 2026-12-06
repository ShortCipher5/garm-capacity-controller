//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const retirementReceiptRoute = "/v1/retirement-receipt"

type retirementReceiptRequest struct {
	Binding  Binding
	Spend    RetirementSpend
	Spent    Head
	Accepted RetirementAccepted
	Nonce    string
}

type retirementReceiptResponse struct {
	Request retirementReceiptRequest
	Record  nativeidentity.RetirementOperationRecord
}

func serveRetirementReceipt(w http.ResponseWriter, r *http.Request, store *Store, enrolled RetirementEnrollment, heads RetirementHeadAuthority, receiptDir string) {
	var in retirementReceiptRequest
	if !retirementBody(r.Body, &in) || !digest(in.Nonce) || in.Binding != enrolled.Binding || in.Spend.Generation != enrolled.OwnerGeneration {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel, alive := cut(r.Context())
	defer cancel()
	rec, err := store.ReadCommittedRetirementAccepted(ctx, receiptDir, heads, enrolled, in.Spend, in.Spent, in.Accepted)
	if err != nil || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	raw, err := json.Marshal(retirementReceiptResponse{Request: in, Record: rec})
	if err != nil || len(raw) > maxReply || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// RetirementReceiptReader can read exact historical receipts only. It is
// separately enrolled and cannot reserve, commit acceptance or arm the owner.
type RetirementReceiptReader struct {
	inner    *Client
	enrolled RetirementEnrollment
}

func NewRetirementReceiptReader(conf ClientConfig, trust *tls.Config, enrolled RetirementEnrollment, readerSPKI string) (*RetirementReceiptReader, error) {
	if conf.Binding != enrolled.Binding || !enrolled.valid() || !digest(readerSPKI) || keyEqual(readerSPKI, enrolled.OwnerSPKISHA256) {
		return nil, ErrUnavailable
	}
	conf.ExpectedEpoch = 0 // archival readers never pin or adopt a journal head
	c, err := newPinnedClient(conf, trust)
	if err != nil || !keyEqual(readerSPKI, c.clientKey) {
		return nil, ErrUnavailable
	}
	return &RetirementReceiptReader{inner: c, enrolled: enrolled}, nil
}

// Read requires exact independently retained operation identity and digest.
// There is deliberately no search by name, latest operation, or Incus state.
// Lookup serves that different contract: exact spent allocation and claim
// under the independently anchored journal. Without that exact binding
// no accepted bytes are discoverable here and the slot remains held.
func (r *RetirementReceiptReader) Read(ctx context.Context, spend RetirementSpend, spent Head, want RetirementAccepted) (nativeidentity.RetirementOperationRecord, error) {
	var zero nativeidentity.RetirementOperationRecord
	if r == nil || r.inner == nil || spend.Generation != r.enrolled.OwnerGeneration || !spent.valid() ||
		!digest(want.ClaimID) || !digest(want.RecordSHA256) || want.OperationID == "" || len(want.OperationID) > 128 {
		return zero, ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return zero, ErrUnavailable
	}
	in := retirementReceiptRequest{Binding: r.enrolled.Binding, Spend: spend, Spent: spent, Accepted: want, Nonce: hex.EncodeToString(nonce[:])}
	body, err := json.Marshal(in)
	if err != nil || len(body) > maxReply {
		return zero, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.inner.conf.Endpoint+retirementReceiptRoute, bytes.NewReader(body))
	if err != nil {
		return zero, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, err := r.inner.http.Do(req)
	if err != nil {
		return zero, ErrUnavailable
	}
	defer res.Body.Close()
	if !alive() || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength > maxReply ||
		!keyEqual(r.inner.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return zero, ErrConflict
	}
	var proof retirementReceiptResponse
	if !retirementBody(res.Body, &proof) || !alive() || proof.Request != in {
		return zero, ErrConflict
	}
	_, actual, err := canonicalRetirementAccepted(proof.Record)
	if err != nil || actual != want {
		return zero, ErrConflict
	}
	return proof.Record, nil
}
