//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
)

const retirementLookupRoute = "/v1/retirement-lookup"
const maxHistoricalReply = 8192
const retirementHistoryHoldHeader = "X-Garm-Retirement-Hold"
const retirementHistoryLimitReason = "history-window-exceeded"

type retirementLookupRequest struct {
	Binding  Binding
	Identity RetirementLookupIdentity
	Nonce    string
}

type retirementLookupResponse struct {
	Request retirementLookupRequest
	Receipt RetirementHistoricalReceipt
}

func serveRetirementLookup(w http.ResponseWriter, r *http.Request, s *Store, e RetirementEnrollment, heads RetirementHeadAuthority, dir string) {
	var q retirementLookupRequest
	if !retirementBody(r.Body, &q) || q.Binding != e.Binding || !digest(q.Nonce) || !q.Identity.valid() {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel, alive := cut(r.Context())
	defer cancel()
	receipt, err := s.lookupRetirementReceipt(ctx, dir, heads, e, q.Identity)
	if err != nil || !alive() {
		if errors.Is(err, ErrRetirementHistoryLimit) && alive() {
			w.Header().Set(retirementHistoryHoldHeader, retirementHistoryLimitReason)
		}
		w.WriteHeader(http.StatusConflict)
		return
	}
	out, err := json.Marshal(retirementLookupResponse{Request: q, Receipt: receipt})
	if err != nil || len(out) > maxHistoricalReply || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(out)
}

// Lookup consumes writer-retained original allocation/incarnation and claim,
// never a native operation ID or acceptance digest learned after a lost ACK.
// The return value is archival acceptance only, never disappearance or release.
func (r *RetirementReceiptReader) Lookup(ctx context.Context, id RetirementLookupIdentity) (RetirementHistoricalReceipt, error) {
	var zero RetirementHistoricalReceipt
	if r == nil || r.inner == nil || !id.valid() || id.Generation != r.enrolled.OwnerGeneration {
		return zero, ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return zero, ErrUnavailable
	}
	in := retirementLookupRequest{Binding: r.enrolled.Binding, Identity: id, Nonce: hex.EncodeToString(nonce[:])}
	body, err := json.Marshal(in)
	if err != nil {
		return zero, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, r.inner.conf.Endpoint+retirementLookupRoute, bytes.NewReader(body))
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
	if !alive() || !keyEqual(r.inner.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return zero, ErrConflict
	}
	if res.StatusCode == http.StatusConflict && res.Header.Get(retirementHistoryHoldHeader) == retirementHistoryLimitReason {
		return zero, ErrRetirementHistoryLimit
	}
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength > maxHistoricalReply {
		return zero, ErrConflict
	}
	var reply retirementLookupResponse
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxHistoricalReply+1))
	if err != nil || len(raw) > maxHistoricalReply || json.Unmarshal(raw, &reply) != nil || !alive() || reply.Request != in {
		return zero, ErrConflict
	}
	canonical, err := json.Marshal(reply)
	if err != nil || !bytes.Equal(canonical, raw) {
		return zero, ErrConflict
	}
	out := reply.Receipt
	_, accepted, err := canonicalRetirementAccepted(out.Operation)
	spend, spendOK := (retirementTransition{Kind: "spend", Spend: out.Spend, Previous: out.Spend.ExpectedHead}).advance(in.Binding)
	accept, acceptOK := (retirementTransition{Kind: "accepted", Spend: out.Spend, Spent: out.Spent, Previous: out.AcceptancePrevious, Accepted: accepted}).advance(in.Binding)
	if err != nil || accepted.ClaimID != id.ClaimID || out.Spend.Allocation != id.Allocation || out.Spend.Incarnation != id.Incarnation ||
		out.Spend.Generation != id.Generation || !spendOK || spend.Next != out.Spent || !acceptOK || accept.Next != out.AcceptanceHead {
		return zero, ErrConflict
	}
	return out, nil
}
