//go:build linux

package tier1writer

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestStagedDirGrantBindsAuthenticStockCreate(t *testing.T) {
	f := setupActiveTier1BackendFixture(t, nativeidentity.DirStorageBackend)
	srv, writerServer := startTestWriterServer(t, t.Context(), f, f.writer1TLS)
	store, ctx := srv.Store(), t.Context()
	active, _, err := store.LookupTier1Activation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ownerConfig := f.lifecycleOwner.Connection
	ownerConfig.StorageBackend = nativeidentity.DirStorageBackend
	owner, err := nativeidentity.ObserveOwnerEpoch(ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.BindOrVerifyNativeOwnerEpoch(ctx, active.Spec.Owners[0].DomainBindingSequence, owner); err != nil {
		t.Fatal(err)
	}
	allocation := fixtureDirAllocation(f, owner)
	allocation.Version, allocation.RequestKey = nativeidentity.DirStagedAllocationVersion, allocation.ID
	storage := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{9}, ed25519.SeedSize))
	ownerSigner := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, ed25519.SeedSize))
	key := storage.Public().(ed25519.PublicKey)
	pin := admission.GuardedDirRoute{Allocation: allocation, OwnerKey: hex.EncodeToString(ownerSigner.Public().(ed25519.PublicKey)),
		StorageKey: hex.EncodeToString(key), FreeFloor: 1 << 20}

	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	profile := state.PoolProfiles[f.poolA]
	ownership, err := stockidentity.Observe(ctx, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	policy := stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata",
		ControllerID: f.controllerID, PoolID: f.poolA, GitHubURL: "https://github.example/example/repo"}
	metadata, err := stockjit.NewManaged(ctx, policy, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	defer metadata.Close()
	osName, arch := string(common.Linux), string(common.Amd64)
	toolURL := "https://stock.invalid/runner-linux-x64.tar.gz"
	boot := common.BootstrapInstance{Name: "runner-original", PoolID: f.poolA, RepoURL: policy.GitHubURL,
		MetadataURL: policy.MetadataURL, JitConfigEnabled: true, InstanceToken: "fixture-token",
		CallbackURL: "https://stock.invalid/api/callback", OSType: common.Linux, OSArch: common.Amd64,
		Flavor: profile.Execution.Flavor, Image: profile.Execution.Image,
		Tools: []common.RunnerApplicationDownload{{OS: &osName, Architecture: &arch, DownloadURL: &toolURL}}}
	subject, err := gatewayCreateIdentity(boot, f.authA)
	if err != nil {
		t.Fatal(err)
	}
	source, err := metadata.FetchProtected(ctx, f.controllerID, boot, f.dirImage, f.dirStockSource)
	if err != nil {
		t.Fatal(err)
	}
	owner, err = nativeidentity.ObserveOwnerEpoch(ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(domain string, value any) string {
		body, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(ed25519.Sign(storage, append([]byte(domain+"\x00"), body...)))
	}
	now := time.Now().UTC()
	challenge := strings.Repeat("e", 64)
	leaseRecord := nativeidentity.DirLeaseStatement{Version: nativeidentity.DirLeaseVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: allocation.Digest(), Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
	raw, _ := json.Marshal(nativeidentity.DirLeaseEnvelope{Statement: leaseRecord, Signature: sign(nativeidentity.DirLeaseVersion, leaseRecord)})
	lease, err := nativeidentity.VerifyDirCustodyLease(raw, key, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	headroomRecord := nativeidentity.DirHeadroomStatement{Version: nativeidentity.DirHeadroomVersion, StorageBackend: nativeidentity.DirStorageBackend,
		AllocationSHA256: allocation.Digest(), BackingDirectory: allocation.BackingDirectory, AvailableBytes: 16 << 30,
		Challenge: challenge, ObservedAt: now, ExpiresAt: now.Add(5 * time.Second)}
	raw, _ = json.Marshal(nativeidentity.DirHeadroomEnvelope{Statement: headroomRecord, Signature: sign(nativeidentity.DirHeadroomVersion, headroomRecord)})
	headroom, err := nativeidentity.VerifyDirHeadroom(raw, key, challenge, now)
	if err != nil {
		t.Fatal(err)
	}
	batch := admission.BrokerGrantBatch{ID: strings.Repeat("a", 64), PolicyRevision: state.Policy.Revision,
		ExpectedSequence: state.Sequence, EvidenceNotBefore: &now, Grants: []admission.BrokerGrantSpec{{
			Authority: f.authA, Host: allocation.Host, HostBindingSequence: f.hostBindingSeq,
			Resources: profile.Resources, Execution: profile.Execution, ExpiresAt: now.Add(time.Minute),
		}}}
	grantEnv := admission.Tier1WriterEnvelope{OperationID: strings.Repeat("b", 64), Generation: 1,
		Role: admission.Tier1RoleAllocator, CallerFingerprint: active.Spec.AllocatorClientLeaf, RequestDigest: strings.Repeat("c", 64)}
	if _, _, _, err := store.ActiveIssueGuardedDirGrant(ctx, grantEnv, batch, pin, owner, lease, headroom, ownership); err != nil {
		t.Fatal(err)
	}
	execution := profile.Execution
	execution.Name = boot.Name
	request := admission.PlacementRequest{Key: nativeidentity.Fingerprint([]byte(f.controllerID + "\x00" + f.poolA + "\x00" + boot.Name)),
		Pool: f.poolA, Execution: execution, Resources: profile.Resources, Hosts: []string{allocation.Host}, Strategy: "first_fit"}
	createEnv := admission.Tier1WriterEnvelope{OperationID: strings.Repeat("d", 64), Generation: 1,
		Role: admission.Tier1RoleGateway, CallerFingerprint: active.Spec.GatewayClientLeaf, RequestDigest: strings.Repeat("e", 64)}
	command := subject.StockCommandDigest
	if _, _, _, err := store.ActiveAdmitGuardedDirStockPlacement(ctx, createEnv, request, f.authA, command, pin, owner, lease, headroom); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
		t.Fatalf("staged grant accepted unbound placement: %v", err)
	}
	if _, _, _, err := store.ActiveAdmitStagedDirStockCreate(ctx, createEnv, request, f.authA, command, pin, stockjit.ProtectedBootstrap{}, f.lifecycleOwner.Policy, owner, lease, headroom); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
		t.Fatalf("staged grant accepted unverified stock identity: %v", err)
	}
	plan, replay, sequence, err := store.ActiveAdmitStagedDirStockCreate(ctx, createEnv, request, f.authA, command, pin, source, f.lifecycleOwner.Policy, owner, lease, headroom)
	if err != nil || replay || plan.Request.Key != request.Key {
		t.Fatalf("staged admission failed: replay=%v error=%v", replay, err)
	}
	_, replay, replaySequence, err := store.ActiveAdmitStagedDirStockCreate(ctx, createEnv, request, f.authA, command, pin, source, f.lifecycleOwner.Policy, owner, lease, headroom)
	if err != nil || !replay || replaySequence != sequence {
		t.Fatalf("staged admission replay changed the operation: %v", err)
	}
	out, err := store.ReadBrokerGrantState(ctx)
	if err != nil || len(out.Reservations) != 1 || out.Allocated.Global.Runners != 1 || len(out.Grants) != 1 ||
		out.Grants[0].State != "consumed" || out.Grants[0].RequestKey != request.Key {
		t.Fatalf("canonical reservation and grant must commit together: grants=%+v charges=%+v err=%v", out.Grants, out.Allocated.Global, err)
	}
	writer := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{8}, ed25519.SeedSize))
	ownerLeaf := active.Spec.Owners[0].OwnerClientLeaf
	if _, err := store.AuthorizeGuardedDirCreate(ctx, pin, 1, ownerLeaf, strings.Repeat("a", 64), owner, lease, headroom, writer); err == nil {
		t.Fatal("CREATE claim accepted a different custody challenge")
	}
	if _, err := store.AuthorizeGuardedDirCreate(ctx, pin, 2, ownerLeaf, challenge, owner, lease, headroom, writer); err == nil {
		t.Fatal("CREATE claim accepted a stale writer generation")
	}
	claim, err := store.AuthorizeGuardedDirCreate(ctx, pin, 1, ownerLeaf, challenge, owner, lease, headroom, writer)
	if err != nil || claim.RequestKey != request.Key || claim.NativeName != boot.Name {
		t.Fatalf("could not issue exact stopped CREATE: %v", err)
	}
	again, err := store.AuthorizeGuardedDirCreate(ctx, pin, 1, ownerLeaf, challenge, owner, lease, headroom, writer)
	if err != nil || again.ParentClaim != claim.ParentClaim || again.Authority.Statement.ClaimSHA256 != claim.Authority.Statement.ClaimSHA256 {
		t.Fatalf("lost CREATE claim response minted a new claim: %v", err)
	}
	raw, err = json.Marshal(claim.Authority)
	if err != nil {
		t.Fatal(err)
	}
	statement := claim.Authority.Statement
	verified, err := nativeidentity.VerifyDirWriteAuthorization(raw, writer.Public().(ed25519.PublicKey), challenge, time.Now())
	if err != nil || !verified.IndependentOf(lease) || !verified.Permits("create", allocation.Digest(), statement.ClaimSHA256,
		statement.DispatchSHA256, headroom.Digest(), "", "", time.Now()) {
		t.Fatalf("signed claim failed verification: %v", err)
	}
	root := allocation.SourceDirectory
	root.Inode++
	pre := nativeidentity.DirPreStart{
		Allocation: allocation, NativeName: claim.NativeName, ParentClaim: claim.ParentClaim,
		CreateClaim: statement.ClaimSHA256, CreateOperation: f.repoB, ResourceID: f.poolB, Root: root,
	}
	recordEnv := admission.Tier1WriterEnvelope{OperationID: strings.Repeat("8", 64), Generation: 1,
		Role: admission.Tier1RoleOwner, CallerFingerprint: ownerLeaf, RequestDigest: strings.Repeat("7", 64)}
	wrong := pre
	wrong.NativeName = "runner-replacement"
	if _, _, err := store.ActiveRecordGuardedDirLifecycle(ctx, recordEnv, pin, admission.GuardedDirLifecycleReport{PreStart: &wrong}, owner); err == nil {
		t.Fatal("staged original accepted a replacement CREATE result")
	}
	if _, _, err := store.ActiveRecordGuardedDirLifecycle(ctx, recordEnv, pin, admission.GuardedDirLifecycleReport{PreStart: &pre}, owner); err != nil {
		t.Fatalf("original CREATE result refused: %v", err)
	}
	if _, err := store.AuthorizeGuardedDirCreate(ctx, pin, 1, ownerLeaf, challenge, owner, lease, headroom, writer); err == nil {
		t.Fatal("writer reauthorized CREATE after retaining the original stopped instance")
	}
	if result, err := store.ReadActiveGuardedDirPreStart(ctx, pin, 1, ownerLeaf, claim.ParentClaim, statement.ClaimSHA256); err != nil || result != pre {
		t.Fatalf("lost receipt did not recover the original: %+v, %v", result, err)
	}
	if _, err := store.ReadActiveGuardedDirPreStart(ctx, pin, 1, ownerLeaf, claim.ParentClaim, strings.Repeat("a", 64)); err == nil {
		t.Fatal("replacement claim recovered an original")
	}
	if _, err := store.AuthorizeGuardedDirBootstrap(ctx, pin, 1, ownerLeaf, challenge, owner, lease, writer, pre); err == nil {
		t.Fatal("CREATE lease authorized bootstrap on a stopped root")
	}
	owner, err = nativeidentity.ObserveOwnerEpoch(ctx, ownerConfig)
	if err != nil {
		t.Fatal(err)
	}
	bootstrapAt := time.Now().UTC()
	bootstrapChallenge := strings.Repeat("6", 64)
	leaseRecord.PreStartSHA256 = pre.Digest()
	leaseRecord.Challenge = bootstrapChallenge
	leaseRecord.ObservedAt, leaseRecord.ExpiresAt = bootstrapAt, bootstrapAt.Add(5*time.Second)
	raw, _ = json.Marshal(nativeidentity.DirLeaseEnvelope{Statement: leaseRecord, Signature: sign(nativeidentity.DirLeaseVersion, leaseRecord)})
	stoppedLease, err := nativeidentity.VerifyDirCustodyLease(raw, key, bootstrapChallenge, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	bootstrap, err := store.AuthorizeGuardedDirBootstrap(ctx, pin, 1, ownerLeaf, bootstrapChallenge, owner, stoppedLease, writer, pre)
	if err != nil {
		t.Fatal(err)
	}
	bootStatement := bootstrap.Authority.Statement
	wantDispatch := nativeidentity.DirBootstrapDispatch(pre, nativeidentity.Fingerprint([]byte(source.Payload())))
	if bootStatement.Phase != "bootstrap" || bootStatement.OriginalSHA256 != pre.Digest() ||
		bootStatement.DispatchSHA256 != wantDispatch || bootStatement.ClaimSHA256 == statement.ClaimSHA256 || bootStatement.HeadroomSHA256 != "" {
		t.Fatalf("bootstrap authorization was not confined to exact stopped original")
	}
	readback := nativeidentity.DirBootstrapReceipt{
		Version: nativeidentity.DirBootstrapReceiptVersion, PreStartSHA256: pre.Digest(), ClaimSHA256: bootStatement.ClaimSHA256,
		DispatchSHA256: bootStatement.DispatchSHA256, ManifestSHA256: strings.Repeat("3", 64), JITSHA256: strings.Repeat("4", 64),
		CompletedAt: time.Now().UTC(),
	}
	signedReceipt := func(receipt nativeidentity.DirBootstrapReceipt) json.RawMessage {
		body, err := json.Marshal(receipt)
		if err != nil {
			t.Fatal(err)
		}
		sig := ed25519.Sign(ownerSigner, append([]byte(receipt.Version+"\x00"), body...))
		raw, err := json.Marshal(nativeidentity.DirBootstrapReceiptEnvelope{Statement: receipt, Signature: hex.EncodeToString(sig)})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	bootstrapEnv := admission.Tier1WriterEnvelope{OperationID: strings.Repeat("5", 64), Generation: 1, Role: admission.Tier1RoleOwner,
		CallerFingerprint: ownerLeaf, RequestDigest: strings.Repeat("4", 64)}
	foreign := readback
	foreign.ClaimSHA256 = statement.ClaimSHA256
	if _, _, err := store.ActiveRecordGuardedDirBootstrap(ctx, bootstrapEnv, pin, owner, signedReceipt(foreign)); err == nil {
		t.Fatal("CREATE authority accepted as bootstrap read-back")
	}
	receipt := signedReceipt(readback)
	replay, sequence, err = store.ActiveRecordGuardedDirBootstrap(ctx, bootstrapEnv, pin, owner, receipt)
	if err != nil || replay {
		t.Fatalf("writer refused original bootstrap read-back: %v", err)
	}
	replay, replaySequence, err = store.ActiveRecordGuardedDirBootstrap(ctx, bootstrapEnv, pin, owner, receipt)
	if err != nil || !replay || sequence != replaySequence {
		t.Fatalf("bootstrap ACK retry changed the original: %v", err)
	}
	gotReceipt, err := store.ReadActiveGuardedDirBootstrap(ctx, pin, 1, ownerLeaf, pre.ParentClaim, bootStatement.ClaimSHA256)
	if err != nil || !bytes.Equal(gotReceipt, receipt) {
		t.Fatalf("bootstrap receipt was unavailable on retained read-back: %v", err)
	}
	gatewayClient, err := NewClient(ClientConfig{Endpoint: writerServer.URL, ServerLeafFingerprint: f.writer1FP,
		ExpectedLineageID: f.lineageID}, f.gatewayTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer gatewayClient.Close()
	gwOperation := admission.Tier1GatewayCreateOperationID(f.authA, boot.Name)
	if _, err := gatewayClient.CreateStockProvider(ctx, gwOperation, 1, boot, f.authA); !errors.Is(err, errGatewayCreateRecoveryRequired) {
		t.Fatalf("normal stock CREATE failed to recognize the original: %v", err)
	}
	if got, err := gatewayClient.RecoverStockProviderCreate(ctx, 1, boot, f.authA); !errors.Is(err, ErrConflict) || got.Handle != "" {
		t.Fatalf("stopped original was published as a running handle: %v", err)
	}
	replacement := boot
	replacement.CallbackURL += "-replacement"
	if _, err := gatewayClient.CreateStockProvider(ctx, gwOperation, 1, replacement, f.authA); !errors.Is(err, ErrConflict) {
		t.Fatalf("same-name changed stock CREATE reached recovery: %v", err)
	}
	recovered, err := store.ReadGuardedDirProviderCreate(ctx, 1, active.Spec.GatewayClientLeaf, subject)
	if err != nil || recovered != admission.GuardedDirProviderCreateStopped {
		t.Fatalf("normal provider lookup missed the stopped result: %v", err)
	}
	final, err := store.ReadBrokerGrantState(ctx)
	if err != nil || len(final.Reservations) != 1 || final.Allocated.Global.Runners != 1 {
		t.Fatal("stock provider retry changed the original charge", err)
	}
	startAt := time.Now().UTC()
	startChallenge := strings.Repeat("5", 64)
	leaseRecord.Challenge, leaseRecord.ObservedAt, leaseRecord.ExpiresAt = startChallenge, startAt, startAt.Add(5*time.Second)
	raw, _ = json.Marshal(nativeidentity.DirLeaseEnvelope{Statement: leaseRecord, Signature: sign(nativeidentity.DirLeaseVersion, leaseRecord)})
	startLease, err := nativeidentity.VerifyDirCustodyLease(raw, key, startChallenge, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	headroomRecord.Challenge, headroomRecord.ObservedAt, headroomRecord.ExpiresAt = startChallenge, startAt, startAt.Add(5*time.Second)
	raw, _ = json.Marshal(nativeidentity.DirHeadroomEnvelope{Statement: headroomRecord, Signature: sign(nativeidentity.DirHeadroomVersion, headroomRecord)})
	startHeadroom, err := nativeidentity.VerifyDirHeadroom(raw, key, startChallenge, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	start, err := store.AuthorizeGuardedDirStart(ctx, pin, 1, ownerLeaf, startChallenge, owner, startLease, startHeadroom, writer, pre)
	if err != nil {
		t.Fatalf("could not issue START after retained bootstrap: %v", err)
	}
	startStatement := start.Authority.Statement
	if startStatement.Phase != "start" || startStatement.OriginalSHA256 != pre.Digest() ||
		startStatement.ClaimSHA256 != nativeidentity.DirStartClaim(pre, nativeidentity.Fingerprint(receipt), startStatement.DispatchSHA256) {
		t.Fatal("START did not bind the original stopped root and retained bootstrap")
	}
	started := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: startStatement.ClaimSHA256, StartOperation: f.poolA,
		RootGeneration: allocation.FilesystemUUID, PIDNamespaceInode: 20, CgroupInode: 30}
	startEnv := admission.Tier1WriterEnvelope{OperationID: strings.Repeat("3", 64), Generation: 1,
		Role: admission.Tier1RoleOwner, CallerFingerprint: ownerLeaf, RequestDigest: strings.Repeat("2", 64)}
	if _, _, err := store.ActiveRecordGuardedDirLifecycle(ctx, startEnv, pin, admission.GuardedDirLifecycleReport{Started: &started}, owner); err != nil {
		t.Fatalf("exact START result refused: %v", err)
	}
	target, err := store.ReadGuardedDirJobTarget(ctx, pin, 1)
	if err != nil || target.RunnerID != 123 || target.OriginalSHA != started.Digest() || target.KnownJobID != 0 {
		t.Fatalf("exact START did not open authenticated assignment discovery: %+v, %v", target, err)
	}
	recordStagedFixtureAssignment(t, store, pin, target)
	status, err := gatewayClient.Status(ctx)
	if err != nil || len(status.GuardedDirPools) != 1 || status.GuardedDirPools[0].HeldOriginals.IntakeClosurePending != 1 ||
		status.GuardedDirPools[0].PoolCharged.Runners != 1 {
		t.Fatalf("completion must keep the exact charge held pending intake: %+v %v", status.GuardedDirPools, err)
	}
}

func recordStagedFixtureAssignment(t *testing.T, store *admission.SQLiteStore, pin admission.GuardedDirRoute, target admission.GuardedDirJobTarget) {
	t.Helper()
	const repoPath = "/repos/example/repo"
	const actions = repoPath + "/actions"
	const jobID = 777
	var complete atomic.Bool
	var oldJob atomic.Bool
	var endpoint string
	start := time.Now().UTC()
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer fixture-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		status := "in_progress"
		if complete.Load() {
			status = "completed"
		}
		startedAt := start
		if oldJob.Load() {
			startedAt = startedAt.Add(-time.Hour)
		}
		repo := map[string]any{"id": 23, "full_name": "example/repo"}
		run := map[string]any{"id": 90, "workflow_id": 17, "run_attempt": 1, "repository": repo,
			"run_started_at": startedAt, "status": status}
		job := map[string]any{"id": jobID, "run_id": 90, "run_attempt": 1, "runner_id": target.RunnerID,
			"runner_name": target.RunnerName, "started_at": startedAt, "status": status,
			"conclusion": nil, "completed_at": nil,
			"url": endpoint + actions + "/jobs/777", "run_url": endpoint + actions + "/runs/90"}
		if status == "completed" {
			run["conclusion"], job["conclusion"], job["completed_at"] = "success", "success", startedAt.Add(time.Nanosecond)
		}
		var value any
		switch r.URL.Path {
		case repoPath:
			value = repo
		case actions + "/jobs/777":
			value = job
		case actions + "/runs/90/attempts/1":
			value = run
		case actions + "/runs/90/attempts/1/jobs":
			value = map[string]any{"total_count": 1, "jobs": []any{job}}
		default:
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := json.NewEncoder(w).Encode(value); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	endpoint = server.URL
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	repo := demandrepair.Repository{GarmID: target.Repository, Host: "github.example", Owner: "example", Name: "repo"}
	client, err := demandrepair.NewCIHealthGitHub(endpoint, repo.Host, "fixture", func(context.Context, string) (string, error) {
		return "fixture-token", nil
	}, &tls.Config{RootCAs: roots}, []demandrepair.Repository{repo})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	source, err := demandrepair.NewCIHealthSource(client, []demandrepair.CIRepository{{Repository: repo, GitHubID: 23}})
	if err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	oldJob.Store(true)
	stale, err := source.ResolveExactActiveRunnerAssignment(ctx, repo.GarmID, jobID, target.RunnerID, target.RunnerName)
	if err != nil {
		t.Fatalf("fixture did not authenticate the pre-START assignment: %v", err)
	}
	if err := store.RecordGuardedDirAssignment(ctx, pin, 1, target, source, stale); !errors.Is(err, admission.ErrGuardedDirLifecycle) {
		t.Fatalf("pre-START assignment was not refused: %v", err)
	}
	oldJob.Store(false)
	active, err := source.ResolveExactActiveRunnerAssignment(ctx, repo.GarmID, jobID, target.RunnerID, target.RunnerName)
	if err != nil {
		t.Fatalf("resolve authenticated actual assignment: %v", err)
	}
	if err := store.RecordGuardedDirAssignment(ctx, pin, 1, target, source, active); err != nil {
		t.Fatal(err)
	}
	complete.Store(true)
	resolved, err := source.ResolveExactRunnerCompletionWithReceipt(ctx, repo.GarmID, jobID, target.RunnerID, target.RunnerName)
	if err != nil {
		t.Fatalf("resolve completion of actual assignment: %v", err)
	}
	receipt, ok := resolved.Completion(source)
	if !ok {
		t.Fatal("missing exact job completion receipt")
	}
	if err := store.RecordGuardedDirCompletion(ctx, pin, 1, target, source, receipt); err != nil {
		t.Fatal(err)
	}
	scope := cihealth.TrendScope{Source: source.SourceID(), RepositoryID: 23, WorkflowID: 17}
	rows, limited, err := store.GuardedDirJobHistory(ctx, scope, source.Repositories()[0], time.Now())
	if err != nil || limited || len(rows) != 1 || rows[0].Job.JobID != jobID || rows[0].Job.Attempt.Attempt != 1 || rows[0].Host != pin.Allocation.Host ||
		rows[0].RunnerID != target.RunnerID || rows[0].CompletedAt.Sub(rows[0].StartedAt) != time.Nanosecond || rows[0].Resources.CPU == 0 {
		t.Fatalf("exact writer job and allocation missing: %+v %v", rows, err)
	}
	if rows[0].GroupID != pin.Allocation.GroupID || rows[0].Timeline["assignment_observed"].IsZero() || rows[0].Timeline["placement"].IsZero() || !rows[0].Timeline["released"].IsZero() {
		t.Fatalf("unexpected original timeline: %+v", rows[0].Timeline)
	}
	scope.WorkflowID++
	if other, _, err := store.GuardedDirJobHistory(ctx, scope, source.Repositories()[0], time.Now()); err != nil || len(other) != 0 {
		t.Fatalf("cross-workflow writer evidence: %v", err)
	}
}
