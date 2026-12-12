//go:build linux

package tier1writer

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// Both reads use the actual allocator endpoint, leaf, candidate and store.
// Only the expected independently configured lineage changes.
func TestCapDenialCaptureRequiresCanonicalWriterLineageInRPC(t *testing.T) {
	f := setupActiveTier1Fixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, s := startTestWriterServer(t, ctx, f, f.writer1TLS)
	makeClient := func(lineage string) *Client {
		t.Helper()
		c, err := NewClient(ClientConfig{Endpoint: s.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: lineage}, f.allocatorTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}
	current := makeClient(f.lineageID)
	plan, err := current.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	req := ObserveCapDenialRequest{
		DecisionAuditSequence: plan.State.Sequence, ExpectedPolicyRevision: plan.State.Policy.Revision,
		ExpectedChargedRunner: strings.Repeat("b", 64),
		CandidateSpec: admission.BrokerGrantSpec{
			Authority: f.authB, Host: "host-a", HostBindingSequence: f.hostBindingSeq,
			Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, Execution: f.execImg,
		},
	}
	// A fresh fixture has no blocked A/B contention. An explicit correct
	// lineage must still be checked and attested on the authenticated response.
	out, err := current.CaptureSharedCapDenial(ctx, req, f.groupID)
	if err != nil || out.Result != "not_observed" || out.LineageSHA256 == "" || out.Observation != nil {
		t.Fatalf("correct lineage did not return the bounded read: %+v %v", out, err)
	}
	wrong := strings.Repeat("c", 64)
	if wrong == f.lineageID {
		wrong = strings.Repeat("d", 64)
	}
	if _, err := makeClient(wrong).ReadPlanningState(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("client following generation changes read a different lineage: %v", err)
	}
	if out, err := makeClient(wrong).CaptureSharedCapDenial(ctx, req, f.groupID); !errors.Is(err, ErrConflict) || out.Schema != "" {
		t.Fatalf("same writer leaf disclosed evidence from a different ledger lineage: %+v %v", out, err)
	}
	if out, err := makeClient("").CaptureSharedCapDenial(ctx, req, f.groupID); !errors.Is(err, ErrUnavailable) || out.Schema != "" {
		t.Fatalf("unpinned capture was not refused: %+v %v", out, err)
	}
	legacy, err := current.ObserveSharedCapDenial(ctx, req)
	if err != nil || legacy.LineageID != "" || legacy.Denied {
		t.Fatalf("existing unversioned evidence read changed: %+v %v", legacy, err)
	}
}
