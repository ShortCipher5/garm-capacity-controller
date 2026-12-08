//go:build linux

package offlinestack

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontrol"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// This fixture supplies a separate CAS authority to the real durable
// custodian transport. It does not qualify installed head storage or ZFS.
type fixtureRetirementHead struct {
	mu          sync.Mutex
	enrollment  writeranchor.RetirementEnrollment
	head        writeranchor.Head
	unavailable bool
}

func (h *fixtureRetirementHead) setUnavailable(unavailable bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.unavailable = unavailable
}

func (h *fixtureRetirementHead) CurrentRetirementHead(ctx context.Context, binding writeranchor.Binding, generation string) (writeranchor.Head, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil || h.unavailable || binding != h.enrollment.Binding || generation != h.enrollment.OwnerGeneration {
		return writeranchor.Head{}, writeranchor.ErrConflict
	}
	return h.head, nil
}

func (h *fixtureRetirementHead) AdvanceRetirementHead(ctx context.Context, binding writeranchor.Binding, generation string, before, after writeranchor.Head) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if ctx.Err() != nil || h.unavailable || binding != h.enrollment.Binding || generation != h.enrollment.OwnerGeneration || h.head != before || after.Epoch != before.Epoch+1 {
		return writeranchor.ErrConflict
	}
	h.head = after
	return nil
}

type fixtureRetirementCustody struct {
	pin    nativecontrol.RetirementArmedExpectation
	owner  *writeranchor.RetirementClient
	reader *writeranchor.RetirementReceiptReader
	heads  *fixtureRetirementHead
	head   writeranchor.Head
}

func newFixtureRetirementCustody(t *testing.T, pki *activeStackPKI, generation, scope string) *fixtureRetirementCustody {
	t.Helper()
	ctx := t.Context()
	serverTLS, _ := pki.mint(t, "custodian", false)
	ownerTLS, _ := pki.mint(t, "retirement-owner", true)
	readerTLS, _ := pki.mint(t, "retirement-reader", true)
	spki := func(conf *tls.Config) string {
		leaf, err := x509.ParseCertificate(conf.Certificates[0].Certificate[0])
		if err != nil {
			t.Fatal(err)
		}
		return writeranchor.CheckpointKey(leaf)
	}
	binding := writeranchor.Binding{Authority: strings.Repeat("a", 64), Scope: scope, Lineage: strings.Repeat("b", 64)}
	e := writeranchor.RetirementEnrollment{Binding: binding, OwnerSPKISHA256: spki(ownerTLS), OwnerGeneration: generation}
	initial := writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("c", 64)}
	private := filepath.Join(t.TempDir(), "custody")
	if err := os.Mkdir(private, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(private, "attempts.db")
	if err := writeranchor.Initialize(ctx, path, binding, initial); err != nil {
		t.Fatal(err)
	}
	store, err := writeranchor.Open(ctx, path, binding, true)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	receipts := filepath.Join(private, "receipts")
	if err := os.Mkdir(receipts, 0700); err != nil {
		t.Fatal(err)
	}
	heads := &fixtureRetirementHead{enrollment: e, head: initial}
	server := httptest.NewUnstartedServer(nil)
	t.Cleanup(server.Close)
	writer, err := writeranchor.NewDurableRetirementServer(server.Listener.Addr().String(), store, serverTLS, e, heads, receipts, spki(readerTLS))
	if err != nil {
		t.Fatal(err)
	}
	server.Config.Handler, server.TLS = writer.Handler, writer.TLSConfig
	server.StartTLS()
	conf := writeranchor.ClientConfig{Endpoint: server.URL, Binding: binding, CustodianSPKISHA256: spki(serverTLS), ExpectedEpoch: initial.Epoch}
	owner, err := writeranchor.NewRetirementClient(conf, ownerTLS, e)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := writeranchor.NewRetirementReceiptReader(conf, readerTLS, e, spki(readerTLS))
	if err != nil {
		t.Fatal(err)
	}
	pin := nativecontrol.RetirementArmedExpectation{Binding: binding, OwnerSPKISHA256: e.OwnerSPKISHA256,
		CustodianSPKISHA256: conf.CustodianSPKISHA256, CustodianEndpoint: conf.Endpoint}
	return &fixtureRetirementCustody{pin: pin, owner: owner, reader: reader, heads: heads, head: initial}
}

func (c *fixtureRetirementCustody) serveArmed(w http.ResponseWriter, r *http.Request, domain, policy, generation, scope string) {
	nonce := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
	if !tier1Hash64(nonce) || c.owner.VerifyRetainedCurrent(r.Context(), c.head) != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	response, err := json.Marshal(struct {
		Version      string                                   `json:"version"`
		DomainID     string                                   `json:"domain_id"`
		PolicyDigest string                                   `json:"policy_digest"`
		Generation   string                                   `json:"generation"`
		Scope        string                                   `json:"scope"`
		Nonce        string                                   `json:"nonce"`
		Expectation  nativecontrol.RetirementArmedExpectation `json:"expectation"`
	}{"native-retirement-armed/v1", domain, policy, generation, scope, nonce, c.pin})
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(response)
}

func (c *fixtureRetirementCustody) acceptDelete(ctx context.Context, original nativeidentity.PhysicalIdentityRecord, in admission.NativeRetirementIntent, claim admission.NativeRetirementClaim, operationID string) error {
	spend, err := nativecontrol.DeriveRetirementSpend(original, c.head)
	if err != nil {
		return err
	}
	next, err := c.owner.Spend(ctx, spend)
	if err != nil {
		return err
	}
	accepted := nativeidentity.RetirementOperationRecord{
		PermitID: in.PermitID, IntentDigest: claim.IntentDigest, ClaimID: claim.ID, RequestDigest: claim.RequestDigest,
		DomainID: in.DomainID, PolicyDigest: in.PolicyDigest, NativeName: in.NativeName, ResourceID: in.ResourceID,
		Dataset: in.Dataset, DatasetGUID: in.DatasetGUID, Step: claim.Step, OperationID: operationID, Outcome: "accepted",
	}
	c.head, err = c.owner.RecordAccepted(ctx, spend, next, accepted)
	return err
}
