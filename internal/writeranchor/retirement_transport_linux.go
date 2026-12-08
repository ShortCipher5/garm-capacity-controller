//go:build linux

package writeranchor

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"time"
)

const retirementRoute = "/v1/retirement-spend"

// RetirementHeadAuthority is a separately retained enrolled monotonic state,
// not the reservation journal. Implementations must not derive either value
// from the journal and must compare the binding, generation and head atomically
// when advancing. A missing record must not initialize itself on first use.
type RetirementHeadAuthority interface {
	CurrentRetirementHead(context.Context, Binding, string) (Head, error)
	AdvanceRetirementHead(context.Context, Binding, string, Head, Head) error
}

type RetirementEnrollment struct {
	Binding         Binding
	OwnerSPKISHA256 string
	OwnerGeneration string
}

type retirementRequest struct {
	Binding Binding
	Spend   RetirementSpend
	Nonce   string
}

type retirementReply struct {
	Request retirementRequest
	Head    Head
}

func (e RetirementEnrollment) valid() bool {
	return e.Binding.valid() && digest(e.OwnerSPKISHA256) && digest(e.OwnerGeneration)
}

func retirementBody(r io.Reader, dst any) bool {
	raw, err := io.ReadAll(io.LimitReader(r, maxReply+1))
	if err != nil || len(raw) > maxReply || json.Unmarshal(raw, dst) != nil {
		return false
	}
	data, err := json.Marshal(dst)
	return err == nil && bytes.Equal(data, raw)
}

// NewRetirementServer serves only the enrolled generation on a dedicated
// retirement store. A committed spend without confirmed external CAS is held;
// it must never be translated into another delivery opportunity.
// NewRetirementServer exposes the commitment-only model. It cannot arm an installed owner.
func NewRetirementServer(address string, s *Store, trust *tls.Config, enrolled RetirementEnrollment, heads RetirementHeadAuthority) (*http.Server, error) {
	return newRetirementServer(address, s, trust, enrolled, heads, "", "")
}

// NewDurableRetirementServer requires operator-provisioned receipt storage and a distinct read-only role.
func NewDurableRetirementServer(address string, s *Store, trust *tls.Config, enrolled RetirementEnrollment, heads RetirementHeadAuthority, receiptDirectory, readerSPKI string) (*http.Server, error) {
	if !digest(readerSPKI) || keyEqual(readerSPKI, enrolled.OwnerSPKISHA256) {
		return nil, ErrUnavailable
	}
	d, err := retirementReceiptDirectory(receiptDirectory)
	if err != nil {
		return nil, err
	}
	if d.Close() != nil {
		return nil, ErrUnavailable
	}
	return newRetirementServer(address, s, trust, enrolled, heads, receiptDirectory, readerSPKI)
}

func newRetirementServer(address string, s *Store, trust *tls.Config, enrolled RetirementEnrollment, heads RetirementHeadAuthority, receiptDirectory, readerSPKI string) (*http.Server, error) {
	if !literalHostPort(address) || s == nil || !s.writable || heads == nil || !enrolled.valid() || s.binding != enrolled.Binding {
		return nil, ErrUnavailable
	}
	fixed, key, err := freezeTLS(trust)
	if err != nil || keyEqual(enrolled.OwnerSPKISHA256, key) || keyEqual(readerSPKI, key) {
		return nil, ErrUnavailable
	}
	fixed.ClientAuth = tls.RequireAndVerifyClientCert
	fixed.ClientCAs = fixed.RootCAs
	fixed.VerifyConnection = func(st tls.ConnectionState) error {
		actual := CheckpointKey(verifiedLeaf(&st))
		if !digest(actual) || (!keyEqual(enrolled.OwnerSPKISHA256, actual) && !keyEqual(readerSPKI, actual)) {
			return ErrUnavailable
		}
		return nil
	}
	server := &http.Server{Addr: address, TLSConfig: fixed, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: operationBudget, WriteTimeout: operationBudget + time.Second, IdleTimeout: 3 * time.Second, MaxHeaderBytes: 4096}
	server.SetKeepAlivesEnabled(false)
	server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != http.MethodPost || (r.URL.Path != retirementRoute && r.URL.Path != retirementAcceptedRoute && r.URL.Path != retirementHeadRoute && r.URL.Path != retirementReceiptRoute && r.URL.Path != retirementLookupRoute && r.URL.Path != retirementReadyRoute) || r.URL.RawPath != "" || r.URL.IsAbs() || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			r.Header.Get("Content-Type") != "application/json" || r.ContentLength <= 0 || r.ContentLength > maxReply || len(r.TransferEncoding) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		actual := CheckpointKey(verifiedLeaf(r.TLS))
		if r.URL.Path == retirementReceiptRoute || r.URL.Path == retirementLookupRoute || r.URL.Path == retirementReadyRoute {
			if receiptDirectory == "" || !digest(actual) || !keyEqual(readerSPKI, actual) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			if r.URL.Path == retirementReadyRoute {
				serveRetirementReady(w, r, s, enrolled, heads, receiptDirectory)
				return
			}
			if r.URL.Path == retirementLookupRoute {
				serveRetirementLookup(w, r, s, enrolled, heads, receiptDirectory)
				return
			}
			serveRetirementReceipt(w, r, s, enrolled, heads, receiptDirectory)
			return
		}
		if !keyEqual(enrolled.OwnerSPKISHA256, actual) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if r.URL.Path == retirementHeadRoute {
			serveRetirementHead(w, r, s, enrolled, heads, receiptDirectory)
			return
		}
		if r.URL.Path == retirementAcceptedRoute {
			serveRetirementAccepted(w, r, s, enrolled, heads, receiptDirectory)
			return
		}
		var in retirementRequest
		if !retirementBody(r.Body, &in) || !digest(in.Nonce) || in.Binding != enrolled.Binding || in.Spend.Generation != enrolled.OwnerGeneration || in.Spend.ExpectedHead.Epoch >= maxEpoch-1 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel, alive := cut(r.Context())
		defer cancel()
		current, err := heads.CurrentRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration)
		if err != nil || !alive() || current != in.Spend.ExpectedHead {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if receiptDirectory != "" {
			journal, err := s.Published(ctx)
			meta := retirementTransition{Kind: "spend", Spend: in.Spend, Previous: current}
			if err != nil || journal != current || !alive() || stageRetirementTransition(receiptDirectory, enrolled.Binding, meta) != nil || !alive() {
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		next, err := s.SpendRetirement(ctx, enrolled.Binding, in.Spend)
		if err != nil || !alive() || heads.AdvanceRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration, current, next) != nil || !alive() {
			w.WriteHeader(http.StatusConflict)
			return
		}
		confirmed, err := heads.CurrentRetirementHead(ctx, enrolled.Binding, enrolled.OwnerGeneration)
		if err != nil || !alive() || confirmed != next {
			w.WriteHeader(http.StatusConflict)
			return
		}
		raw, err := json.Marshal(retirementReply{Request: in, Head: next})
		if err != nil || !alive() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(raw)
	})
	return server, nil
}

type RetirementClient struct {
	inner    *Client
	enrolled RetirementEnrollment
}

func NewRetirementClient(conf ClientConfig, trust *tls.Config, enrolled RetirementEnrollment) (*RetirementClient, error) {
	if !enrolled.valid() || conf.Binding != enrolled.Binding {
		return nil, ErrUnavailable
	}
	c, err := NewClient(conf, trust)
	if err != nil || !keyEqual(c.clientKey, enrolled.OwnerSPKISHA256) {
		return nil, ErrUnavailable
	}
	return &RetirementClient{inner: c, enrolled: enrolled}, nil
}

// Spend has no retry path. An error, including a lost acknowledgement, leaves
// the caller without authority to issue DELETE or reclaim the runner charge.
func (c *RetirementClient) Spend(ctx context.Context, spend RetirementSpend) (Head, error) {
	if c == nil || c.inner == nil || spend.Generation != c.enrolled.OwnerGeneration || !spend.ExpectedHead.valid() ||
		spend.ExpectedHead.Epoch >= maxEpoch-1 || !digest(spend.Allocation) || !digest(spend.Incarnation) {
		return Head{}, ErrConflict
	}
	ctx, cancel, alive := cut(ctx)
	defer cancel()
	var nonce [32]byte
	if _, err := rand.Read(nonce[:]); err != nil || !alive() {
		return Head{}, ErrUnavailable
	}
	in := retirementRequest{Binding: c.enrolled.Binding, Spend: spend, Nonce: hex.EncodeToString(nonce[:])}
	body, err := json.Marshal(in)
	if err != nil {
		return Head{}, ErrUnavailable
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.inner.conf.Endpoint+retirementRoute, bytes.NewReader(body))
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
	var reply retirementReply
	expected := c.PredictSpend(spend)
	if !retirementBody(res.Body, &reply) || !alive() || reply.Request != in || reply.Head != expected {
		return Head{}, ErrUncertain
	}
	return reply.Head, nil
}

// PredictSpend derives the exact proposed commitment for read-only recovery.
// A prediction carries no authority until VerifyRetainedCurrent confirms it.
func (c *RetirementClient) PredictSpend(spend RetirementSpend) Head {
	if c == nil || c.inner == nil || spend.Generation != c.enrolled.OwnerGeneration ||
		!spend.ExpectedHead.valid() || spend.ExpectedHead.Epoch >= maxEpoch-1 || !digest(spend.Allocation) || !digest(spend.Incarnation) {
		return Head{}
	}
	id := retirementHash("garm-retirement-allocation/v1", spend.Allocation)
	return Head{Epoch: spend.ExpectedHead.Epoch + 1, CheckpointSHA256: retirementHash("garm-retirement-spend/v1",
		c.enrolled.Binding.Lineage, spend.ExpectedHead.CheckpointSHA256, id, spend.Incarnation, spend.Generation)}
}
