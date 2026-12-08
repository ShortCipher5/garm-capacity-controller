package onboarding

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type connectionObserver struct{}

func (connectionObserver) PhysicalIdentity(context.Context) (incusapi.PhysicalServerIdentity, error) {
	return incusapi.PhysicalServerIdentity{}, nil
}
func TestConnectionServiceScopesApprovalAndCancelsRevokedReads(t *testing.T) {
	budget := admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}
	s, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{Global: budget, Hosts: map[string]admission.Host{"host": {Budget: budget, Mode: "disabled", ObservedAt: time.Now()}}, Pools: map[string]admission.Pool{"pool": {Budget: budget, Hosts: []string{"host"}}}, MaxObservationAge: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	calls := 0
	closed := 0
	targets := map[string]ConnectionTarget{"alias": {Endpoint: "https://192.0.2.10:8443", Project: "runners", Factory: func(admission.Connection) (Observer, func(), error) {
		calls++
		return connectionObserver{}, func() { closed++ }, nil
	}}}
	service, err := NewConnectionService(s, targets, []string{"static"})
	if err != nil {
		t.Fatal(err)
	}
	c := admission.Connection{ID: "candidate", Endpoint: targets["alias"].Endpoint, Project: "runners", CredentialRef: "alias", ServerKeySHA256: strings.Repeat("a", 64)}
	ctx := context.Background()
	bad := c
	bad.Endpoint = "https://192.0.2.11:8443"
	if _, err = service.Put(ctx, bad, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("credential escaped target policy")
	}
	bad = c
	bad.ID = "static"
	if _, err = service.Put(ctx, bad, 0); !errors.Is(err, ErrDenied) {
		t.Fatal("static profile replaced")
	}
	c, err = service.Put(ctx, c, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err = service.Resolve(ctx, c.ID); !errors.Is(err, ErrDenied) || calls != 0 {
		t.Fatal("draft used credentials")
	}
	c, err = service.Transition(ctx, c.ID, c.Revision, "approved", c.ServerKeySHA256)
	if err != nil || calls != 0 {
		t.Fatal("approval contacted host", err)
	}
	read, _, revision, close, err := service.Resolve(ctx, c.ID)
	if err != nil || revision != c.Revision || calls != 1 {
		t.Fatal(err)
	}
	if _, err = service.Transition(ctx, c.ID, c.Revision, "revoked", ""); err != nil {
		t.Fatal(err)
	}
	if read.Err() != context.Canceled {
		t.Fatal("revocation left read running")
	}
	close()
	if closed != 1 {
		t.Fatal("transport not closed")
	}
	if _, _, _, _, err = service.Resolve(ctx, c.ID); !errors.Is(err, ErrDenied) {
		t.Fatal("revoked connection resolved")
	}
}

func TestReadOnlyConnectionStartupNeverWithdrawsGuidedEnrollment(t *testing.T) {
	ctx := t.Context()
	budget := admission.Resources{CPU: 1000, RAM: 2048, Disk: 4096, Runners: 1}
	s, err := admission.OpenSQLite(filepath.Join(t.TempDir(), "ledger.db"), admission.Config{
		Global:            budget,
		Hosts:             map[string]admission.Host{"legacy": {Budget: budget, Mode: "disabled", ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{"legacy": {Budget: budget, Hosts: []string{"legacy"}}},
		MaxObservationAge: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	daemon := testsupport.NewFakeIncus(t, "explicit-guided-startup")
	const mib = 1 << 20
	daemon.SetHostResources(8, 16*1024*mib, nil)
	daemon.SetConnectedEnrollmentPool("dir", 12000*mib, 2000*mib)
	observer := daemon.ConnectedEnrollmentObserver(t, "runner-pool")
	identity, err := observer.PhysicalIdentity(ctx)
	if err != nil {
		t.Fatal(err)
	}
	target := ConnectionTarget{Endpoint: daemon.Server.URL, Project: "runners", StoragePool: "runner-pool",
		ExpectedKey: identity.ServerKeyFingerprint(), Factory: func(admission.Connection) (Observer, func(), error) {
			return observer, func() {}, nil
		}}
	managed, err := NewConnectionService(s, map[string]ConnectionTarget{"managed": target}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := managed.RevalidateGuidedEnrollment(ctx); !errors.Is(err, admission.ErrConnectedEnrollmentUnavailable) {
		t.Fatalf("managed revalidation should not infer a missing migration: %v", err)
	}
	if err := s.InitializeGuidedOnboarding(ctx); err != nil {
		t.Fatal(err)
	}
	c, err := managed.Put(ctx, admission.Connection{ID: "connected", CredentialRef: "managed", Endpoint: target.Endpoint,
		Project: target.Project, ServerKeySHA256: target.ExpectedKey}, 0)
	if err != nil {
		t.Fatal(err)
	}
	c, err = managed.Transition(ctx, c.ID, c.Revision, "approved", c.ServerKeySHA256)
	if err != nil {
		t.Fatal(err)
	}
	const reviewID = "11111111-1111-4111-8111-111111111111"
	start := time.Now().UTC()
	bracket, _, err := observer.BeginDiscoveryOrigin(ctx, reviewID, c.ID, c.Revision)
	if err != nil {
		t.Fatal(err)
	}
	capability, err := observer.ReadConnectedReviewCapability(ctx, bracket)
	if err != nil {
		t.Fatal(err)
	}
	origin, err := bracket.Finish()
	if err != nil {
		t.Fatal(err)
	}
	snapshot, err := json.Marshal(map[string]any{"connected_enrollment_capability": capability})
	if err != nil {
		t.Fatal(err)
	}
	review, err := s.RecordConnectionDiscoveryReviewWithOrigin(ctx, reviewID, c.ID, start, snapshot, nil, c.Revision, origin)
	if err != nil {
		t.Fatal(err)
	}
	enrolled, err := managed.EnrollReviewedHost(ctx, review, "guided", budget, "disabled")
	if err != nil {
		t.Fatal(err)
	}

	withoutPool := target
	withoutPool.StoragePool = ""
	readOnly, err := NewConnectionService(s, map[string]ConnectionTarget{"managed": withoutPool}, nil)
	if err != nil {
		t.Fatal(err)
	}
	assertCurrent := func() {
		t.Helper()
		if active, err := s.ActiveConnectedHostEnrollment(ctx, "guided"); err != nil || active.ID != enrolled.ID {
			t.Fatalf("exact durable receipt was disturbed: %+v, %v", active, err)
		}
		if current, err := s.Connection(ctx, c.ID); err != nil || current.State != "approved" || current.Revision != c.Revision {
			t.Fatalf("connection revision disturbed: %+v, %v", current, err)
		}
	}
	assertCurrent()
	if err := managed.RevalidateGuidedEnrollment(ctx); err != nil {
		t.Fatal(err)
	}
	assertCurrent()
	if err := readOnly.RevalidateGuidedEnrollment(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ActiveConnectedHostEnrollment(ctx, "guided"); !errors.Is(err, admission.ErrDenied) {
		t.Fatalf("explicit managed withdrawal left receipt active: %v", err)
	}
	if revoked, err := s.Connection(ctx, c.ID); err != nil || revoked.State != "revoked" || revoked.Revision != c.Revision+1 {
		t.Fatalf("explicit managed withdrawal did not revoke exact revision: %+v %v", revoked, err)
	}
}
