//go:build linux

package writeranchor

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type retirementTestAuthority struct {
	mu       sync.Mutex
	enrolled RetirementEnrollment
	head     Head
	reject   bool
}

func (a *retirementTestAuthority) CurrentRetirementHead(_ context.Context, b Binding, gen string) (Head, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enrolled.Binding != b || a.enrolled.OwnerGeneration != gen {
		return Head{}, ErrConflict
	}
	return a.head, nil
}

func (a *retirementTestAuthority) AdvanceRetirementHead(_ context.Context, b Binding, gen string, before, after Head) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.enrolled.Binding != b || a.enrolled.OwnerGeneration != gen || a.reject || a.head != before || after.Epoch != before.Epoch+1 {
		return ErrConflict
	}
	a.head = after
	return nil
}

func TestRetirementTransportRequiresIndependentHeadAndFreshOwner(t *testing.T) {
	for _, lost := range []bool{false, true} {
		name := "confirmed"
		if lost {
			name = "independent authority refused"
		}
		t.Run(name, func(t *testing.T) {
			_, binding, first, s := fixture(t)
			seed, owner, other := testsupport.NativeTLS(t, http.NotFoundHandler())
			serverTrust := &tls.Config{RootCAs: owner.RootCAs, Certificates: seed.TLS.Certificates}
			enrolled := RetirementEnrollment{Binding: binding, OwnerSPKISHA256: CheckpointKey(leaf(t, owner)), OwnerGeneration: repeated("a")}
			heads := &retirementTestAuthority{enrolled: enrolled, head: first, reject: lost}
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			if unavailable, _ := NewRetirementServer(l.Addr().String(), s, serverTrust, enrolled, nil); unavailable != nil {
				t.Fatal("server started without independent authority")
			}
			server, err := NewRetirementServer(l.Addr().String(), s, serverTrust, enrolled, heads)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() { done <- server.ServeTLS(l, "", "") }()
			defer func() { _ = server.Close(); <-done }()
			conf := ClientConfig{Endpoint: "https://" + l.Addr().String(), Binding: binding, CustodianSPKISHA256: CheckpointKey(leaf(t, serverTrust)), ExpectedEpoch: first.Epoch}
			if _, err := NewRetirementClient(conf, other, enrolled); err == nil {
				t.Fatal("accepted different owner certificate")
			}
			c, err := NewRetirementClient(conf, owner, enrolled)
			if err != nil {
				t.Fatal(err)
			}
			if err := c.VerifyCurrent(t.Context(), first); err != nil {
				t.Fatalf("startup refused exact independent head: %v", err)
			}
			wrong := first
			wrong.CheckpointSHA256 = repeated("f")
			if c.VerifyCurrent(t.Context(), wrong) == nil {
				t.Fatal("startup adopted custodian head in place of incorrect independent pin")
			}
			req := RetirementSpend{ExpectedHead: first, Allocation: repeated("1"), Incarnation: repeated("2"), Generation: enrolled.OwnerGeneration}
			next, err := c.Spend(t.Context(), req)
			if lost {
				if err == nil || next != (Head{}) {
					t.Fatalf("ack despite unconfirmed head: %+v %v", next, err)
				}
			} else if err != nil || next.Epoch != first.Epoch+1 {
				t.Fatalf("first spend: %+v %v", next, err)
			}
			if c.VerifyCurrent(t.Context(), first) == nil {
				t.Fatal("accepted stale or torn startup after reservation")
			}
			if replay, err := c.Spend(t.Context(), req); err == nil || replay != (Head{}) {
				t.Fatalf("replayed spend: %+v %v", replay, err)
			}
			if !lost {
				unconfirmed := nativeidentity.RetirementOperationRecord{Step: "delete", Outcome: "unknown", ClaimID: repeated("b"), IntentDigest: repeated("c"), RequestDigest: repeated("d"), PermitID: repeated("e"), OperationID: "original-incus-delete-operation"}
				if _, err := c.RecordAccepted(t.Context(), req, next, unconfirmed); err == nil {
					t.Fatal("unconfirmed native operation committed")
				}
				accepted := unconfirmed
				accepted.Outcome = "accepted"
				recorded, err := c.RecordAccepted(t.Context(), req, next, accepted)
				if err != nil || recorded.Epoch != next.Epoch+1 {
					t.Fatalf("acceptance commit: %+v %v", recorded, err)
				}
				if replay, err := c.RecordAccepted(t.Context(), req, next, accepted); err == nil || replay != (Head{}) {
					t.Fatal("replayed accepted acknowledgement")
				}
			}

			req.Allocation = repeated("3")
			if lost {
				if bypass, err := c.Spend(t.Context(), req); err == nil || bypass != (Head{}) {
					t.Fatalf("bypass held checkpoint: %+v %v", bypass, err)
				}
			}
		})
	}
}
