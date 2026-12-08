//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const retirementAcceptedRoute = "/v1/retirement-accepted"

type retirementAcceptedRequest struct {
	Binding Binding
	Spend   RetirementSpend
	Spent   Head
	Record  nativeidentity.RetirementOperationRecord
	Nonce   string
}

type retirementAcceptedResponse struct {
	Request retirementAcceptedRequest
	Head    Head
}

func retirementAcceptance(record nativeidentity.RetirementOperationRecord) (RetirementAccepted, bool) {
	_, accepted, err := canonicalRetirementAccepted(record)
	return accepted, err == nil
}

func serveRetirementAccepted(w http.ResponseWriter, r *http.Request, s *Store, enrolled RetirementEnrollment, heads RetirementHeadAuthority, receiptDirectory string) {
	var in retirementAcceptedRequest
	if !retirementBody(r.Body, &in) || !digest(in.Nonce) || in.Binding != enrolled.Binding || in.Spend.Generation != enrolled.OwnerGeneration {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	accepted, ok := retirementAcceptance(in.Record)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	ctx, cancel, alive := cut(r.Context())
	defer cancel()
	current, err := heads.CurrentRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration)
	if err != nil || !alive() || current != in.Spent {
		w.WriteHeader(http.StatusConflict)
		return
	}
	if receiptDirectory != "" {
		id := retirementHash("garm-retirement-allocation/v1", in.Spend.Allocation)
		original, err := s.Original(ctx, id)
		if err != nil || !alive() || original == nil || original.State != "committed" ||
			original.Advance.Previous != in.Spend.ExpectedHead || original.Advance.Next != in.Spent {
			w.WriteHeader(http.StatusConflict)
			return
		}
		staged, err := StageRetirementAccepted(receiptDirectory, in.Record)
		meta := retirementTransition{Kind: "accepted", Spend: in.Spend, Spent: in.Spent, Previous: current, Accepted: accepted}
		if err != nil || staged != accepted || !alive() || stageRetirementTransition(receiptDirectory, enrolled.Binding, meta) != nil || !alive() {
			w.WriteHeader(http.StatusConflict)
			return
		}
	}
	next, err := s.RecordRetirementAccepted(ctx, enrolled.Binding, in.Spend, in.Spent, current, accepted)
	if err != nil || !alive() || heads.AdvanceRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration, current, next) != nil || !alive() {
		w.WriteHeader(http.StatusConflict)
		return
	}
	confirmed, err := heads.CurrentRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration)
	if err != nil || !alive() || confirmed != next {
		w.WriteHeader(http.StatusConflict)
		return
	}
	payload, err := json.Marshal(retirementAcceptedResponse{Request: in, Head: next})
	if err != nil || !alive() {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(payload)
}

// RecordAccepted proves only that exact operation bytes were received, hashed
// and anchored. It cannot recover missing bytes or authorize physical dispatch.
func (c *RetirementClient) RecordAccepted(ctx context.Context, spend RetirementSpend, spent Head, record nativeidentity.RetirementOperationRecord) (Head, error) {
	if c == nil || c.inner == nil || spend.Generation != c.enrolled.OwnerGeneration ||
		!spend.ExpectedHead.valid() || !spent.valid() || spent.Epoch != spend.ExpectedHead.Epoch+1 || spent.Epoch == maxEpoch {
		return Head{}, ErrConflict
	}
	accepted, ok := retirementAcceptance(record)
	if !ok {
		return Head{}, ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return Head{}, ErrUnavailable
	}
	in := retirementAcceptedRequest{Binding: c.enrolled.Binding, Spend: spend, Spent: spent, Record: record, Nonce: hex.EncodeToString(nonce[:])}
	data, err := json.Marshal(in)
	if err != nil || len(data) > maxReply {
		return Head{}, ErrConflict
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.inner.conf.Endpoint+retirementAcceptedRoute, bytes.NewReader(data))
	if err != nil {
		return Head{}, ErrUnavailable
	}
	req.GetBody = nil
	req.Header.Set("Content-Type", "application/json")
	res, err := c.inner.http.Do(req)
	if err != nil {
		return Head{}, ErrUncertain
	}
	defer res.Body.Close()
	if !alive() || res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" || res.ContentLength > maxReply ||
		!keyEqual(c.inner.conf.CustodianSPKISHA256, CheckpointKey(verifiedLeaf(res.TLS))) {
		return Head{}, ErrUncertain
	}
	var reply retirementAcceptedResponse
	expected := Head{Epoch: spent.Epoch + 1, CheckpointSHA256: retirementHash("garm-retirement-accepted/v1", in.Binding.Lineage,
		spent.CheckpointSHA256, spent.CheckpointSHA256, retirementHash("garm-retirement-allocation/v1", spend.Allocation),
		accepted.ClaimID, accepted.OperationID, accepted.RecordSHA256)}
	if !retirementBody(res.Body, &reply) || !alive() || reply.Request != in || reply.Head != expected {
		return Head{}, ErrUncertain
	}
	return reply.Head, nil
}
