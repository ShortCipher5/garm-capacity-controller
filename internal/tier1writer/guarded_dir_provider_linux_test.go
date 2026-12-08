//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	common "github.com/cloudbase/garm-provider-common/params"
)

type lostDirProviderAcknowledgement struct{ creates atomic.Int32 }

func (*lostDirProviderAcknowledgement) Prepare(context.Context, nativeidentity.DirAllocation) (dircustody.LeaseRequest, error) {
	return dircustody.LeaseRequest{Challenge: strings.Repeat("e", 64)}, nil
}

func (o *lostDirProviderAcknowledgement) Create(context.Context, uint64, nativeidentity.DirAllocation, admission.ExecutionPlan, string) (nativeidentity.DirIncarnation, error) {
	o.creates.Add(1)
	return nativeidentity.DirIncarnation{}, ErrUnavailable
}

func TestFirstStockDirProviderCreateChargesBeforeOwnerDispatch(t *testing.T) {
	ctx := t.Context()
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend)
	srv, writer := startTestWriterServer(t, ctx, f, f.writer1TLS)
	store := srv.Store()
	cfg := f.lifecycleOwner.Connection
	cfg.StorageBackend = nativeidentity.DirStorageBackend
	owner, err := nativeidentity.ObserveOwnerEpoch(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	a := fixtureDirAllocation(f, owner)
	a.Version, a.RequestKey = nativeidentity.DirStagedAllocationVersion, a.ID
	storage := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	sign := func(domain string, v any) string {
		raw, _ := json.Marshal(v)
		return hex.EncodeToString(ed25519.Sign(storage, append([]byte(domain+"\x00"), raw...)))
	}
	custodyServer, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q dircustody.LeaseRequest
		if r.URL.Path != "/v1/lease" || json.NewDecoder(r.Body).Decode(&q) != nil || q.PreStart != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		now := time.Now().UTC()
		lease := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: "dir", AllocationSHA256: a.Digest(),
			Challenge: q.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
		sample := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: "dir", AllocationSHA256: a.Digest(),
			BackingDirectory: a.BackingDirectory, AvailableBytes: 16 << 30, Challenge: q.Challenge, ObservedAt: now, ExpiresAt: now.Add(8 * time.Second)}
		w.Header().Set("Content-Type", "application/json")
		raw, _ := json.Marshal(dircustody.LeaseReply{
			Lease:    nativeidentity.DirLeaseEnvelope{Statement: lease, Signature: sign(lease.Version, lease)},
			Headroom: nativeidentity.DirHeadroomEnvelope{Statement: sample, Signature: sign(sample.Version, sample)}})
		_, _ = w.Write(raw)
	}))
	custody, err := dircustody.NewClient(custodyServer.URL, writeranchor.CheckpointKey(custodyServer.Certificate()), trust)
	if err != nil {
		t.Fatal(err)
	}
	jit := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: f.controllerID, PoolID: f.poolA, GitHubURL: "https://github.example/example/repo"}
	metadata, err := stockjit.NewManaged(ctx, jit, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Close()
	mock := &lostDirProviderAcknowledgement{}
	pin := admission.GuardedDirRoute{Allocation: a, OwnerKey: strings.Repeat("c", 64), StorageKey: hex.EncodeToString(storage.Public().(ed25519.PublicKey)), FreeFloor: 1 << 20}
	err = srv.AttachGuardedDirWriter(ctx, []GuardedDirWriterEnrollment{{Route: pin, Lease: custody, Reader: custody, OwnerEndpoint: cfg.Endpoint, OwnerTLS: cfg.TLS,
		Provider: &GuardedDirProviderEnrollment{Policy: f.lifecycleOwner.Policy, Metadata: metadata, Stock: f.dirStockSource, Owner: mock},
		ObservePool: func(ctx context.Context, _ admission.StockProviderAuthority) (stockidentity.Observation, error) {
			return stockidentity.Observe(ctx, f.dirStockSource)
		}}})
	if err != nil {
		t.Fatal(err)
	}
	clientCfg := ClientConfig{Endpoint: writer.URL, ServerLeafFingerprint: f.writer1FP}
	allocator, err := NewClient(clientCfg, f.allocatorTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer allocator.Close()
	gateway, err := NewClient(clientCfg, f.gatewayTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer gateway.Close()
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	profile := state.PoolProfiles[f.poolA]
	now := time.Now().UTC()
	batch := admission.BrokerGrantBatch{ID: strings.Repeat("a", 64), PolicyRevision: state.Policy.Revision, ExpectedSequence: state.Sequence, EvidenceNotBefore: &now,
		Grants: []admission.BrokerGrantSpec{{Authority: f.authA, Host: a.Host, HostBindingSequence: f.hostBindingSeq, Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: now.Add(time.Minute)}}}
	request := GuardedDirGrantRequest{MutationHeader: MutationHeader{OperationID: strings.Repeat("b", 64), Generation: 1},
		RequestKey: a.RequestKey, Batch: batch, LeaseRequest: dircustody.LeaseRequest{Challenge: strings.Repeat("e", 64)}}
	if _, err := allocator.IssueGuardedDirGrant(ctx, request); err != nil {
		t.Fatal(err)
	}
	osName, arch := string(common.Linux), string(common.Amd64)
	toolURL := "https://stock.invalid/runner-linux-x64.tar.gz"
	b := common.BootstrapInstance{Name: "runner-original", PoolID: f.poolA, RepoURL: jit.GitHubURL, MetadataURL: jit.MetadataURL, JitConfigEnabled: true, InstanceToken: "fixture-token",
		CallbackURL: "https://stock.invalid/api/callback", OSType: common.Linux, OSArch: common.Amd64, Flavor: profile.Execution.Flavor, Image: profile.Execution.Image,
		Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}}}
	op := admission.Tier1GatewayCreateOperationID(f.authA, b.Name)
	if _, err := gateway.CreateStockProvider(ctx, op, 1, b, f.authA); err == nil {
		t.Fatal("lost owner acknowledgement reported success")
	}
	if n := mock.creates.Load(); n != 1 {
		t.Fatalf("owner dispatches %d", n)
	}
	if _, err := gateway.CreateStockProvider(ctx, op, 1, b, f.authA); !errors.Is(err, errGatewayCreateRecoveryRequired) {
		t.Fatalf("original was not routed to recovery: %v", err)
	}
	final, err := store.ReadBrokerGrantState(ctx)
	if err != nil || final.Allocated.Global.Runners != 1 || len(final.Reservations) != 1 || mock.creates.Load() != 1 {
		t.Fatalf("retry changed original admission or dispatch: %v", err)
	}
	// A replaced owner neither consumes the old grant nor inherits its charge.
	successor := owner.Record()
	successor.DomainID = strings.Repeat("1", 64)
	successor.PolicyDigest = strings.Repeat("2", 64)
	successor.NativeServerKey = strings.Repeat("3", 64)
	successor.Incarnation = strings.Repeat("4", 64)
	successor.ScopeSHA256 = strings.Repeat("5", 64)
	successor.NativeOrigin = nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + successor.DomainID))
	successor.NativeScope = nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + successor.DomainID + "\x00default"))
	f.dirSuccessorEpoch.Store(&successor)
	nextConfig := cfg
	nextConfig.DomainID, nextConfig.PolicyDigest = successor.DomainID, successor.PolicyDigest
	nextConfig.ExpectedOwnerEpoch, nextConfig.ExpectedOwnerScope = successor.Incarnation, successor.ScopeSHA256
	nextEpoch, err := nativeidentity.ObserveOwnerEpoch(ctx, nextConfig)
	if err != nil {
		t.Fatal(err)
	}
	next := pin
	next.PreviousAllocationSHA = strings.Repeat("6", 64)
	next.Allocation.ID, next.Allocation.RequestKey = strings.Repeat("d", 64), strings.Repeat("d", 64)
	next.Allocation.DomainID, next.Allocation.PolicyDigest = successor.DomainID, successor.PolicyDigest
	next.Allocation.NativeServerKey, next.Allocation.NativeOrigin, next.Allocation.NativeScope = successor.NativeServerKey, successor.NativeOrigin, successor.NativeScope
	next.Allocation.OwnerIncarnation, next.Allocation.OwnerScopeSHA256 = successor.Incarnation, successor.ScopeSHA256
	next.Allocation.BackingFile.Inode++
	next.Allocation.SourceDirectory.MountID++
	next.Allocation.FilesystemUUID = "8ee0a53a-4c2e-47f2-8356-de709339df36"
	if err := store.EnrollGuardedDirGeneration(ctx, next, nextEpoch); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
		t.Fatalf("incorrect predecessor was not fenced: %v", err)
	}
	next.PreviousAllocationSHA = a.Digest()
	if err := store.EnrollGuardedDirGeneration(ctx, next, nextEpoch); err != nil {
		t.Fatal(err)
	}
	currentOwner, err := nativeidentity.ObserveOwnerEpoch(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.EnrollGuardedDirGeneration(ctx, pin, currentOwner); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
		t.Fatalf("old configuration could be promoted on rollback: %v", err)
	}
	if err := store.VerifyRetainedGuardedDirGeneration(ctx, pin); err != nil {
		t.Fatalf("original enrollment could no longer be recovered: %v", err)
	}
	if _, err := gateway.CreateStockProvider(ctx, op, 1, b, f.authA); !errors.Is(err, errGatewayCreateRecoveryRequired) || mock.creates.Load() != 1 {
		t.Fatalf("generation change redispatched original CREATE: %v", err)
	}
	final, err = store.ReadBrokerGrantState(ctx)
	if err != nil || final.Allocated.Global.Runners != 1 {
		t.Fatalf("generation change freed the original charge: %v", err)
	}
}
