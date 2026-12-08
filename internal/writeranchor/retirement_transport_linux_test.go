//go:build linux

package writeranchor

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"os"
	"path/filepath"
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
			dir := t.TempDir()
			if err := os.Chmod(dir, 0700); err != nil {
				t.Fatal(err)
			}
			readerSPKI := CheckpointKey(leaf(t, other))
			server, err := NewDurableRetirementServer(l.Addr().String(), s, serverTrust, enrolled, heads, dir, readerSPKI)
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
			readerConfig := conf
			readerConfig.ExpectedEpoch = 0
			archive, err := NewRetirementReceiptReader(readerConfig, other, enrolled, readerSPKI)
			if err != nil || archive.VerifyReady(t.Context()) != nil {
				t.Fatalf("exact reader did not verify current durable service: %v", err)
			}
			otherArchive, err := NewRetirementReceiptReader(conf, other, enrolled, readerSPKI)
			if err != nil || !archive.SameEnrollment(otherArchive) || archive.SeparateRoleKeys(leaf(t, owner)) ||
				archive.SeparateRoleKeys(leaf(t, serverTrust)) || archive.SeparateRoleKeys(leaf(t, other)) {
				t.Fatalf("reader enrollment equivalence or role separation failed: %v", err)
			}
			wrongEnrollment := enrolled
			wrongEnrollment.OwnerGeneration = repeated("b")
			wrongReader, err := NewRetirementReceiptReader(readerConfig, other, wrongEnrollment, readerSPKI)
			if err != nil || archive.SameEnrollment(wrongReader) || wrongReader.VerifyReady(t.Context()) == nil {
				t.Fatal("reader accepted a substituted native owner generation")
			}
			ownerAsReader := &RetirementReceiptReader{inner: c.inner, enrolled: enrolled}
			if ownerAsReader.VerifyReady(t.Context()) == nil {
				t.Fatal("owner credential was granted reader readiness")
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
			readyErr := archive.VerifyReady(t.Context())
			if (readyErr != nil) != lost {
				t.Fatalf("reader readiness did not track current independent agreement: %v", readyErr)
			}
			if c.VerifyCurrent(t.Context(), first) == nil {
				t.Fatal("accepted stale or torn startup after reservation")
			}
			if replay, err := c.Spend(t.Context(), req); err == nil || replay != (Head{}) {
				t.Fatalf("replayed spend: %+v %v", replay, err)
			}
			if !lost {
				unconfirmed := nativeidentity.RetirementOperationRecord{Step: "delete", Outcome: "unknown", ClaimID: repeated("b"), IntentDigest: repeated("c"), RequestDigest: repeated("d"), PermitID: repeated("e"), OperationID: "original-incus-delete-operation", PolicyDigest: repeated("f"), DomainID: "domain", NativeName: "runner", ResourceID: "physical", Dataset: "pool/runner", DatasetGUID: "guid"}
				if _, err := c.RecordAccepted(t.Context(), req, next, unconfirmed); err == nil {
					t.Fatal("unconfirmed native operation committed")
				}
				accepted := unconfirmed
				accepted.Outcome = "accepted"
				recorded, err := c.RecordAccepted(t.Context(), req, next, accepted)
				if err != nil || recorded.Epoch != next.Epoch+1 {
					t.Fatalf("acceptance commit: %+v %v", recorded, err)
				}
				_, expected, err := canonicalRetirementAccepted(accepted)
				if err != nil {
					t.Fatal(err)
				}
				read, err := archive.Read(t.Context(), req, next, expected)
				if err != nil || read != accepted {
					t.Fatalf("archived exact receipt: %+v %v", read, err)
				}
				falsified := expected
				falsified.RecordSHA256 = repeated("1")
				if _, err := archive.Read(t.Context(), req, next, falsified); err == nil {
					t.Fatal("receipt reader substituted another digest")
				}
				wrongRole := &RetirementReceiptReader{inner: c.inner, enrolled: enrolled}
				if _, err := wrongRole.Read(t.Context(), req, next, expected); err == nil {
					t.Fatal("owner TLS credential read archived bytes")
				}
				onlyReader := *archive.inner
				onlyReader.conf.ExpectedEpoch = recorded.Epoch
				readerWriter := &RetirementClient{inner: &onlyReader, enrolled: enrolled}
				if readerWriter.VerifyCurrent(t.Context(), recorded) == nil {
					t.Fatal("reader TLS credential armed owner")
				}
				q := RetirementLookupIdentity{Allocation: req.Allocation, Incarnation: req.Incarnation, Generation: req.Generation, ClaimID: accepted.ClaimID}
				later := req
				later.Allocation = repeated("8")
				later.Incarnation = repeated("9")
				later.ExpectedHead = recorded
				laterHead, err := c.Spend(t.Context(), later)
				if err != nil {
					t.Fatal(err)
				}
				history, err := archive.Lookup(t.Context(), q)
				if err != nil || history.Operation != accepted || history.Spent != next || history.AcceptanceHead != recorded {
					t.Fatalf("lookup through later spend: %+v %v", history, err)
				}
				wrongClaim := q
				wrongClaim.ClaimID = repeated("7")
				if _, err := archive.Lookup(t.Context(), wrongClaim); err == nil {
					t.Fatal("lookup adopted unrelated claim")
				}
				if err := os.Remove(filepath.Join(dir, laterHead.CheckpointSHA256)); err != nil {
					t.Fatal(err)
				}
				if _, err := archive.Lookup(t.Context(), q); err == nil {
					t.Fatal("lookup trusted epoch numbers without intervening checkpoint inputs")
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
