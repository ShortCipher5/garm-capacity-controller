package nativecontrol

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestGuardedCreateGrantRequiresPinnedFreshExactGeneration(t *testing.T) {
	for _, mode := range []string{"exact", "old-epoch", "different-generation", "lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			envelope := claimEnvelope()
			envelope.DomainBindingSequence, envelope.ReconciliationEpoch = 7, 9
			digest, err := admission.NativeEnvelopeDigest(envelope)
			if err != nil {
				t.Fatal(err)
			}
			parent := admission.FreshNativeClaim{ClaimID: strings.Repeat("e", 64), EnvelopeDigest: digest, Envelope: envelope}
			step := admission.NativeOperationClaim{ID: strings.Repeat("f", 64), ParentClaimID: parent.ClaimID, PermitID: envelope.PermitID,
				EnvelopeDigest: digest, RequestDigest: envelope.BodyDigest, Step: admission.NativeCreateStopped}
			scope := strings.Repeat("1", 64)
			var calls atomic.Int32
			server, _, owner := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var request admission.GuardedCreateDispatchRequest
				if r.URL.Path != guardedCreateDispatchPath || r.Method != http.MethodPost ||
					json.NewDecoder(r.Body).Decode(&request) != nil || request.ClaimID != step.ID || request.OwnerScope != scope {
					t.Error("guarded request changed or hit an unexpected route")
				}
				if _, err := admission.AuthenticateNativeOwner(r.TLS); err != nil {
					t.Error("owner did not present authenticated mTLS identity")
				}
				if mode == "lost-reply" {
					conn, _, err := w.(http.Hijacker).Hijack()
					if err != nil {
						t.Error(err)
						return
					}
					conn.Close()
					return
				}
				grant := admission.GuardedCreateDispatchGrant{Request: request, DomainID: envelope.DomainID, PolicyDigest: envelope.PolicyDigest,
					EnrolledGeneration: envelope.DomainBindingSequence, ReconciliationEpoch: envelope.ReconciliationEpoch, GrantedAt: time.Now().UTC()}
				if mode == "old-epoch" {
					grant.ReconciliationEpoch--
				}
				if mode == "different-generation" {
					grant.EnrolledGeneration++
				}
				respond(w, http.StatusCreated, grant)
			}))
			client, err := NewClaimClient(ClaimConfiguration{Endpoint: server.URL, TLS: owner,
				ControllerServerLeaf: nativeidentity.Fingerprint(server.TLS.Certificates[0].Certificate[0]), OwnerClientLeaf: fingerprint(owner),
				DomainID: envelope.DomainID, PolicyDigest: envelope.PolicyDigest})
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			if err := client.commitGuardedCreate(context.Background(), parent, step, scope); (err == nil) != (mode == "exact") {
				t.Fatalf("unexpected result for %s: %v", mode, err)
			}
			if calls.Load() != 1 {
				t.Fatal("transport retried or skipped original request")
			}
		})
	}
}
