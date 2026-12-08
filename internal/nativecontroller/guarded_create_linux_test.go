//go:build linux

package nativecontroller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

const guardedGeneration = "44444444-4444-4444-8444-444444444444"
const stopRetireOp = "55555555-5555-4555-8555-555555555555"
const deleteRetireOp = "66666666-6666-4666-8666-666666666666"

type guardedOwnerFixture struct {
	t                       *testing.T
	mu                      sync.Mutex
	mode                    string
	incarnation             string
	scopeSHA256             string
	liveResourceID          string
	liveGeneration          string
	liveDatasetGUID         string
	livePIDNSInode          uint64
	liveCgroupInode         uint64
	proofMutator            func(*nativeretained.PhysicalProofDescriptor)
	proofNotFound           bool
	journalRecordedAt       time.Time
	descriptor              nativeidentity.Descriptor
	store                   *admission.SQLiteStore
	authority               admission.NativeOwnerAuthority
	parent                  admission.FreshNativeClaim
	create, start           admission.NativeOperationClaim
	bootstrap               admission.NativeBootstrapClaim
	retireIntent            admission.NativeRetirementIntent
	stopClaim, deleteClaim  admission.NativeRetirementClaim
	createCalls, startCalls int
	bootstrapCalls          int
	stopCalls, deleteCalls  int
}

func (o *guardedOwnerFixture) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()
	w.Header().Set(nativeidentity.OwnerEpochHeader, o.incarnation)
	w.Header().Set(nativeidentity.OwnerEpochScopeHeader, o.scopeSHA256)
	if r.URL.Path == "/test/auth" {
		a, e := admission.AuthenticateNativeOwner(r.TLS)
		if e != nil {
			o.t.Error(e)
		}
		o.authority = a
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == nativeidentity.OwnerEpochPath {
		challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		if !hash(challenge) {
			w.WriteHeader(400)
			return
		}
		json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
			Version:             nativeidentity.OwnerEpochVersion,
			DomainID:            o.descriptor.DomainID,
			PolicyDigest:        o.descriptor.PolicyDigest,
			OwnerServerLeaf:     o.descriptor.OwnerServerLeaf,
			OwnerClientLeaf:     o.descriptor.OwnerClientLeaf,
			NativeServerKey:     o.descriptor.NativeServerKey,
			NativeOrigin:        o.descriptor.NativeOrigin,
			NativeScope:         o.descriptor.NativeScope,
			NativeServerName:    o.descriptor.NativeServerName,
			NativeServerVersion: o.descriptor.NativeServerVersion,
			ScopeSHA256:         o.scopeSHA256,
			Incarnation:         o.incarnation,
			Challenge:           challenge,
		})
		return
	}
	if r.URL.Path == nativeidentity.Path {
		json.NewEncoder(w).Encode(o.descriptor)
		return
	}
	if r.Header.Get(nativeidentity.OwnerEpochHeader) != o.incarnation ||
		r.Header.Get(nativeidentity.OwnerEpochScopeHeader) != o.scopeSHA256 {
		w.WriteHeader(409)
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == "/v1/native/executions" {
		o.createCalls++
		var in struct {
			Envelope admission.NativeExecutionEnvelope `json:"envelope"`
			UserData string                            `json:"user_data"`
		}
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		digest, err := admission.NativeEnvelopeDigest(in.Envelope)
		if err != nil {
			w.WriteHeader(500)
			return
		}
		parent, err := o.store.ConsumeNativeExecution(r.Context(), o.authority, in.Envelope.PermitID, digest)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.parent = parent
		claim, err := o.store.ClaimNativeCreate(r.Context(), o.authority, parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.create = claim
		if o.mode == "create-lost-ack" {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/recovery") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/recovery")
		if o.parent.ClaimID == "" || o.parent.Envelope.PermitID != permit {
			w.WriteHeader(404)
			return
		}
		rec := nativeidentity.ExecutionRecoveryRecord{
			PermitID:         o.parent.Envelope.PermitID,
			EnvelopeDigest:   o.parent.EnvelopeDigest,
			ParentClaimID:    o.parent.ClaimID,
			DomainID:         o.parent.Envelope.DomainID,
			PolicyDigest:     o.parent.Envelope.PolicyDigest,
			OwnerIncarnation: o.incarnation,
			OwnerScopeSHA256: o.scopeSHA256,
			NativeName:       o.parent.Envelope.NativeName,
			CreateOutcome:    "absent",
			BootstrapOutcome: "absent",
			StartOutcome:     "absent",
		}
		if o.create.ID != "" {
			rec.CreateStepClaimID = o.create.ID
			rec.CreateOutcome = "succeeded"
		}
		if o.bootstrap.ID != "" {
			rec.BootstrapClaimID = o.bootstrap.ID
			rec.BootstrapOutcome = "verified"
		}
		if o.start.ID != "" {
			rec.StartStepClaimID = o.start.ID
			rec.StartOutcome = "succeeded"
		}
		json.NewEncoder(w).Encode(rec)
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap") {
		o.bootstrapCalls++
		claim, err := o.store.ClaimNativeBootstrap(r.Context(), o.authority, o.parent.Envelope.PermitID, o.parent.EnvelopeDigest, o.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.bootstrap = claim
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/bootstraps/"+o.bootstrap.ID {
		p := o.bootstrap.Plan
		json.NewEncoder(w).Encode(nativeidentity.BootstrapRecord{
			ClaimID: o.bootstrap.ID, PlanDigest: o.bootstrap.PlanDigest,
			PermitID: p.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ParentClaimID,
			DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			ResourceID: p.ResourceID, ImageFingerprint: p.ImageFingerprint, Outcome: "verified",
			LaunchSHA256: p.LaunchSHA256, LaunchBytes: p.LaunchBytes, JITSHA256: p.JITSHA256, JITBytes: p.JITBytes,
			LaunchMode: "0600", LaunchType: "file", JITMode: "0600", JITType: "file",
		})
		return
	}
	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start") {
		o.startCalls++
		claim, err := o.store.ClaimNativeStart(r.Context(), o.authority, o.parent.Envelope.PermitID, o.parent.EnvelopeDigest, o.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.start = claim
		if o.mode == "start-lost-ack" {
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/operations/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/operations/")
		terminal := strings.HasSuffix(id, "/terminal")
		id = strings.TrimSuffix(id, "/terminal")
		claim := o.create
		op := createOp
		if id == o.start.ID {
			claim = o.start
			op = startOp
		}
		if id == "" || id != claim.ID {
			w.WriteHeader(404)
			return
		}
		outcome := "accepted"
		rid := ""
		if claim.Step == admission.NativeStart || terminal {
			rid = resource
		}
		if terminal {
			outcome = "succeeded"
		}
		json.NewEncoder(w).Encode(nativeidentity.OperationRecord{
			PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID,
			Step: claim.Step, StepClaimID: claim.ID, DomainID: o.parent.Envelope.DomainID,
			PolicyDigest: o.parent.Envelope.PolicyDigest, NativeName: o.parent.Envelope.NativeName,
			OperationID: op, Outcome: outcome, ResourceID: rid,
		})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/quotas/"+o.create.ID {
		env := o.parent.Envelope
		bytes := env.Resources.Disk * (1 << 20)
		json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{
			PermitID: o.create.PermitID, EnvelopeDigest: o.create.EnvelopeDigest, ParentClaimID: o.create.ParentClaimID,
			CreateStepClaimID: o.create.ID, DomainID: env.DomainID, PolicyDigest: env.PolicyDigest,
			NativeName: env.NativeName, ResourceID: resource, CreateOperationID: createOp,
			Backend: "zfs", Dataset: "private/containers/" + env.NativeName, DatasetGUID: "98765",
			QuotaKind: "quota", RequestedBytes: bytes, EnforcedBytes: bytes, InstanceState: "stopped",
		})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/identities/"+o.start.ID {
		p := o.parent
		json.NewEncoder(w).Encode(nativeidentity.IdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName,
			CreateStepClaimID: o.create.ID, CreateOperationID: createOp,
			StartStepClaimID: o.start.ID, StartOperationID: startOp,
			ResourceID: resource, Generation: guardedGeneration, DatasetGUID: "98765",
		})
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/physical-identities/"+o.start.ID {
		p := o.parent
		json.NewEncoder(w).Encode(nativeidentity.PhysicalIdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
			OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
			NativeName: p.Envelope.NativeName, CreateStepClaimID: o.create.ID, CreateOperationID: createOp,
			StartStepClaimID: o.start.ID, StartOperationID: startOp,
			ResourceID: resource, Generation: guardedGeneration,
			StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: "98765",
			PIDNamespaceInode: 4026532201, CgroupInode: 819204,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/current-incarnation") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/current-incarnation")
		challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		if !hash(challenge) || o.parent.Envelope.PermitID != permit || o.start.ID == "" {
			w.WriteHeader(409)
			return
		}
		liveRes := o.liveResourceID
		if liveRes == "" {
			liveRes = resource
		}
		liveGen := o.liveGeneration
		if liveGen == "" {
			liveGen = guardedGeneration
		}
		liveGUID := o.liveDatasetGUID
		if liveGUID == "" {
			liveGUID = "98765"
		}
		livePIDNS := o.livePIDNSInode
		if livePIDNS == 0 {
			livePIDNS = 4026532201
		}
		liveCgroup := o.liveCgroupInode
		if liveCgroup == 0 {
			liveCgroup = 819204
		}
		p := o.parent.Envelope
		json.NewEncoder(w).Encode(nativeidentity.CurrentIncarnationRecord{
			PermitID:          p.PermitID,
			DomainID:          p.DomainID,
			PolicyDigest:      p.PolicyDigest,
			OwnerIncarnation:  o.incarnation,
			OwnerScopeSHA256:  o.scopeSHA256,
			NativeName:        p.NativeName,
			CreateOperationID: createOp,
			StartOperationID:  startOp,
			ResourceID:        liveRes,
			Generation:        liveGen,
			StorageBackend:    "zfs",
			Dataset:           "private/containers/" + p.NativeName,
			DatasetGUID:       liveGUID,
			PIDNamespaceInode: livePIDNS,
			CgroupInode:       liveCgroup,
			ContainerState:    "running",
			Challenge:         challenge,
		})
		return
	}
	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/journal") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/journal")
		if o.journalRecordedAt.IsZero() || o.parent.Envelope.PermitID != permit {
			w.WriteHeader(503)
			return
		}
		p := o.parent.Envelope
		json.NewEncoder(w).Encode(nativeidentity.ProtectedJournalRecord{
			PermitID:           p.PermitID,
			EnvelopeDigest:     o.parent.EnvelopeDigest,
			DomainID:           p.DomainID,
			PolicyDigest:       p.PolicyDigest,
			NativeName:         p.NativeName,
			ResourceID:         resource,
			ImageFingerprint:   p.Execution.Fingerprint,
			InitSHA256:         strings.Repeat("3", 64),
			State:              "process_tree_exited_unqualified",
			RecordAt:           o.journalRecordedAt,
			GuestNetworkClosed: true,
			ExitCode:           0,
		})
		return
	}
	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/retire-stop") || strings.HasSuffix(r.URL.Path, "/retire-delete")) {
		step := admission.NativeRetireStop
		if strings.HasSuffix(r.URL.Path, "/retire-delete") {
			step = admission.NativeRetireDelete
			o.deleteCalls++
		} else {
			o.stopCalls++
		}
		var in admission.NativeRetirementIntent
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		rawIntent, _ := json.Marshal(in)
		intentDigest := nativeidentity.Fingerprint(rawIntent)
		claim, err := o.store.ClaimNativeRetirement(r.Context(), o.authority, in.PermitID, intentDigest, step)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.retireIntent = in
		if step == admission.NativeRetireStop {
			o.stopClaim = claim
			if o.mode == "retire-stop-lost-ack" {
				o.mode = ""
				w.WriteHeader(500)
				return
			}
		} else {
			o.deleteClaim = claim
			if o.mode == "retire-delete-lost-ack" {
				o.mode = ""
				w.WriteHeader(500)
				return
			}
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"retirement_claim_id": claim.ID})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/retirement-operations/") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/native/retirement-operations/")
		if strings.HasSuffix(rest, "/physical-proof") {
			if o.proofNotFound {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			claimID := strings.TrimSuffix(rest, "/physical-proof")
			challenge := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			if !hash(challenge) || o.deleteClaim.ID == "" || claimID != o.deleteClaim.ID {
				w.WriteHeader(409)
				return
			}
			now := time.Now().UTC()
			p := o.parent
			in := o.retireIntent
			delRec := nativeidentity.RetirementOperationRecord{
				PermitID: in.PermitID, IntentDigest: o.deleteClaim.IntentDigest, ClaimID: o.deleteClaim.ID,
				RequestDigest: o.deleteClaim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
				NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
				DatasetGUID: in.DatasetGUID, Step: admission.NativeRetireDelete, OperationID: deleteRetireOp, Outcome: "succeeded",
			}
			origRec := nativeidentity.PhysicalIdentityRecord{
				PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
				DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				NativeName: p.Envelope.NativeName, CreateStepClaimID: o.create.ID, CreateOperationID: createOp,
				StartStepClaimID: o.start.ID, StartOperationID: startOp,
				ResourceID: resource, Generation: guardedGeneration,
				StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: "98765",
				PIDNamespaceInode: 4026532201, CgroupInode: 819204,
			}
			desc := nativeretained.PhysicalProofDescriptor{
				Version:               nativeretained.PhysicalProofVersion,
				Challenge:             challenge,
				IssuedAt:              now,
				OwnerIncarnation:      o.incarnation,
				OwnerScopeSHA256:      o.scopeSHA256,
				Owner:                 o.descriptor,
				Original:              origRec,
				Delete:                delRec,
				StorageBackend:        "zfs",
				CgroupInode:           819204,
				CgroupRemoved:         true,
				CgroupObservedAt:      now,
				NamespaceInode:        4026532201,
				NamespaceTerminated:   true,
				NamespaceObservedAt:   now,
				InstanceAbsent:        true,
				InstanceObservedAt:    now,
				DatasetIdentityAbsent: true,
				DatasetObservedAt:     now,
				StorageObservedAt:     now,
				RootGUID:              "111",
				RootQuotaBytes:        16 << 30,
				RootUsedBytes:         1 << 20,
				RootAvailableBytes:    15 << 30,
				PoolGUID:              "222",
				PoolLoadGUID:          "333",
				PoolFreeingBytes:      0,
				PoolAllocatedBytes:    1 << 20,
				PoolFreeBytes:         31 << 30,
				PoolSizeBytes:         32 << 30,
			}
			if o.proofMutator != nil {
				o.proofMutator(&desc)
			}
			json.NewEncoder(w).Encode(desc)
			return
		}
		terminal := strings.HasSuffix(rest, "/terminal")
		claimID := strings.TrimSuffix(rest, "/terminal")
		claim := o.stopClaim
		op := stopRetireOp
		if claimID == o.deleteClaim.ID {
			claim = o.deleteClaim
			op = deleteRetireOp
		}
		if claimID == "" || claimID != claim.ID {
			w.WriteHeader(404)
			return
		}
		outcome := "accepted"
		if terminal {
			outcome = "succeeded"
		}
		in := o.retireIntent
		json.NewEncoder(w).Encode(nativeidentity.RetirementOperationRecord{
			PermitID:      in.PermitID,
			IntentDigest:  claim.IntentDigest,
			ClaimID:       claim.ID,
			RequestDigest: claim.RequestDigest,
			DomainID:      in.DomainID,
			PolicyDigest:  in.PolicyDigest,
			NativeName:    in.NativeName,
			ResourceID:    in.ResourceID,
			Dataset:       in.Dataset,
			DatasetGUID:   in.DatasetGUID,
			Step:          claim.Step,
			OperationID:   op,
			Outcome:       outcome,
		})
		return
	}
	w.WriteHeader(404)
}

func setupGuardedCreateFixture(t *testing.T, mode string) (testFixture, *guardedOwnerFixture, stockjit.ProtectedBootstrap) {
	t.Helper()
	return setupGuardedCreateFixtureWithBudget(t, mode, time.Second)
}

func setupGuardedCreateFixtureWithBudget(t *testing.T, mode string, terminalBudget time.Duration) (testFixture, *guardedOwnerFixture, stockjit.ProtectedBootstrap) {
	t.Helper()
	ctx := context.Background()
	owner := &guardedOwnerFixture{
		t:           t,
		mode:        mode,
		incarnation: strings.Repeat("7", 64),
		scopeSHA256: strings.Repeat("8", 64),
	}
	server, controllerTLS, ownerTLS := testsupport.NativeTLS(t, http.HandlerFunc(owner.serve))
	domain := strings.Repeat("a", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	raw, _ := json.Marshal(files)
	image := protectedboot.ImageDescriptor{InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64), BundleDigest: protectedboot.Hash(raw), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files}
	poolID := "11111111-1111-4111-8111-111111111111"
	repoID := "22222222-2222-4222-8222-222222222222"
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: "controller", Host: "a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{poolID: {Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64), Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"}, StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &image}},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner.descriptor = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(server.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "test-owner",
		NativeServerVersion: "6.0.4",
	}
	endpoint := nativeidentity.Configuration{
		Endpoint: server.URL, TLS: controllerTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: owner.descriptor.OwnerServerLeaf, OwnerClientLeaf: owner.descriptor.OwnerClientLeaf,
	}
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	cfg := admission.Config{
		Global:            budget,
		Hosts:             map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{poolID: {Budget: budget, Hosts: []string{"a"}}},
		MaxObservationAge: time.Hour,
	}
	path := t.TempDir() + "/ledger.db"
	s, err := admission.OpenSQLite(path, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	if err := s.PrepareGuardedStockTier1Journal(ctx); err != nil {
		t.Fatal(err)
	}
	owner.store = s
	fence, err := s.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := nativeidentity.Observe(ctx, endpoint)
	if err != nil {
		t.Fatal(err)
	}
	measured, err := admission.ObservedNativeHostBinding("a", observed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.BindHostIdentities(ctx, fence, []admission.HostBinding{measured}); err != nil {
		t.Fatal(err)
	}
	host, err := s.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	binding, err := s.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: "controller", Host: "a", HostBindingSequence: host.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: endpoint.OwnerClientLeaf, OwnerServerLeaf: endpoint.OwnerServerLeaf,
	}, observed)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{Host: "a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}}); err != nil {
		t.Fatal(err)
	}
	tr := &http.Transport{TLSClientConfig: ownerTLS, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Get(server.URL + "/test/auth")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()

	garmServer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/pools/" + poolID:
			json.NewEncoder(w).Encode(map[string]any{"id": poolID, "repo_id": repoID, "provider_name": "stock", "flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64", "max_runners": 4})
		case "/api/v1/instances/runner-test":
			json.NewEncoder(w).Encode(map[string]any{"id": "99999999-9999-4999-8999-999999999999", "name": "runner-test", "pool_id": poolID, "provider_name": "stock", "agent_id": 777, "status": "creating", "runner_status": "pending"})
		case "/api/v1/metadata/credentials/runner":
			json.NewEncoder(w).Encode(map[string]any{"agentId": 777, "agentName": "runner-test", "gitHubUrl": "https://github.com/example/disposable", "ephemeral": true, "disableUpdate": true, "workFolder": "_work"})
		case "/api/v1/metadata/credentials/credentials":
			fmt.Fprint(w, `{"scheme":"OAuth","secret":"fixture"}`)
		case "/api/v1/metadata/credentials/credentials_rsaparams":
			fmt.Fprint(w, `{"private":"fixture"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(garmServer.Close)
	roots := x509.NewCertPool()
	roots.AddCert(garmServer.Certificate())
	trust := &tls.Config{RootCAs: roots}
	ownership := stockidentity.Configuration{Endpoint: garmServer.URL, Token: "admin", Provider: "stock", Pool: poolID, TLS: trust}
	stockObs, err := stockidentity.Observe(ctx, ownership)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	auth := admission.StockProviderAuthority{Controller: "controller", PoolID: poolID, ProviderName: "stock", ClientFingerprint: strings.Repeat("f", 64)}
	execImage := admission.ExecutionImage{Controller: "controller", Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64"}
	if _, err := s.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
		SourceIdentity: stockObs.SourceIdentity(), SizeProfile: "small", Authority: auth, Execution: execImage,
	}, stockObs, map[int64]nativeapi.Policy{binding.Sequence: policy}); err != nil {
		t.Fatal(err)
	}
	meta, err := stockjit.New(stockjit.Policy{MetadataURL: garmServer.URL + "/api/v1/metadata", ControllerID: "controller", PoolID: poolID, GitHubURL: "https://github.com/example/disposable"}, trust)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(meta.Close)
	bootInstance := common.BootstrapInstance{
		Name: "runner-test", PoolID: poolID, Flavor: "small", Image: "prebuilt",
		OSType: common.Linux, OSArch: common.Amd64, JitConfigEnabled: true,
		MetadataURL: garmServer.URL + "/api/v1/metadata", InstanceToken: "instance-secret",
		RepoURL: "https://github.com/example/disposable",
	}
	source, err := meta.FetchProtected(ctx, "controller", bootInstance, image, ownership)
	if err != nil {
		t.Fatal(err)
	}
	state, err := s.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.IssueBrokerGrants(ctx, admission.BrokerGrantBatch{
		ID: strings.Repeat("c", 64), ExpectedSequence: state.Sequence, PolicyRevision: state.Policy.Revision,
		Grants: []admission.BrokerGrantSpec{{Authority: auth, Host: "a", HostBindingSequence: host.Sequence, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1}, Execution: execImage, ExpiresAt: time.Now().Add(time.Hour)}},
	}); err != nil {
		t.Fatal(err)
	}
	execImage.Name = "runner-test"
	digest := strings.Repeat("b", 64)
	req := admission.PlacementRequest{
		Key:  nativeidentity.Fingerprint([]byte("controller\x00" + poolID + "\x00runner-test")),
		Pool: poolID, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execImage, Hosts: []string{"a"}, Strategy: "first_fit",
	}
	plan, err := s.AdmitStockProviderPlacement(ctx, req, auth, digest)
	if err != nil {
		t.Fatal(err)
	}
	cconfig := Configuration{
		Store: s, Policy: policy, Owner: endpoint, DomainBindingSequence: binding.Sequence,
		PollInterval: 10 * time.Millisecond, TerminalTimeout: terminalBudget, RequireOwnerEpoch: true,
	}
	coord, err := NewGuarded(ctx, cconfig)
	if err != nil {
		t.Fatal(err)
	}
	return testFixture{c: coord, s: s, plan: plan, host: host, auth: auth, digest: digest, config: cconfig, path: path}, owner, source
}

func TestGuardedCreateBindsPhysicalRunnerAndRecoversStartLostACKWithoutSecondCreate(t *testing.T) {
	ctx := context.Background()
	f, owner, source := setupGuardedCreateFixture(t, "start-lost-ack")

	if _, err := f.c.ExecuteGuardedOriginal(ctx, f.plan, f.host, f.auth, f.digest, source); !errors.Is(err, admission.ErrDispatchUnknown) {
		t.Fatalf("expected ErrDispatchUnknown on lost START ACK, got %v", err)
	}

	// Simulate controller restart: reopen SQLite and construct a fresh guarded coordinator.
	if err := f.s.Close(); err != nil {
		t.Fatal(err)
	}
	reopened, err := admission.OpenSQLite(f.path, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reopened.Close() })
	owner.mu.Lock()
	owner.store = reopened
	owner.mu.Unlock()

	cfg := f.config
	cfg.Store = reopened
	reconnected, err := NewGuarded(ctx, cfg)
	if err != nil {
		t.Fatalf("reconnect coordinator failed: %v", err)
	}
	// The retained START and physical receipts still describe the original.
	// A fresh same-name read with a different generation cannot publish it.
	owner.mu.Lock()
	owner.liveGeneration = "abababab-abab-4bab-8bab-abababababab"
	owner.mu.Unlock()
	if _, err := reconnected.RecoverGuardedOriginal(ctx, f.plan.Request.Key, f.auth, f.digest); !errors.Is(err, admission.ErrGuardedStockCreateUnresolved) {
		t.Fatalf("expected a held same-name replacement after lost ACK, got %v", err)
	}
	state, unresolved, _, err := reopened.ClassifyGuardedStockCreate(ctx, f.plan.Request.Key, f.auth, f.digest)
	if err != nil || state != admission.GuardedStockCreateInFlight || unresolved.Handle.Handle.String() != "" {
		t.Fatalf("mismatched physical evidence settled the CREATE: state=%d err=%v", state, err)
	}
	snapshot, err := reopened.Snapshot(ctx)
	if err != nil || snapshot.Allocated.Global.Runners != 1 {
		t.Fatalf("mismatched physical evidence changed the original charge: %v", err)
	}
	owner.mu.Lock()
	owner.liveGeneration = ""
	owner.mu.Unlock()

	recovered, err := reconnected.RecoverGuardedOriginal(ctx, f.plan.Request.Key, f.auth, f.digest)
	if err != nil {
		t.Fatalf("RecoverGuardedOriginal failed: %v", err)
	}
	if recovered.Handle.Handle.String() == "" || recovered.Physical.ResourceID != resource ||
		recovered.Physical.Generation != guardedGeneration || recovered.Physical.StorageBackend != "zfs" ||
		recovered.Physical.DatasetGUID != "98765" || recovered.Physical.PIDNamespaceInode != 4026532201 ||
		recovered.Physical.CgroupInode != 819204 || recovered.Physical.RunnerID != 777 ||
		recovered.Physical.StockInstanceID != "99999999-9999-4999-8999-999999999999" {
		t.Fatalf("unexpected recovered physical binding: %+v", recovered)
	}
	owner.mu.Lock()
	creates, boots, starts := owner.createCalls, owner.bootstrapCalls, owner.startCalls
	owner.mu.Unlock()
	if creates != 1 || boots != 1 || starts != 1 {
		t.Fatalf("recovery reissued owner mutations: creates=%d boots=%d starts=%d", creates, boots, starts)
	}
	owner.mu.Lock()
	owner.liveDatasetGUID = "98766"
	owner.mu.Unlock()
	if _, err := reconnected.RecoverGuardedOriginal(ctx, f.plan.Request.Key, f.auth, f.digest); !errors.Is(err, admission.ErrStockDeleteIdentity) {
		t.Fatalf("expected historical CREATE recovery to refuse changed live storage, got %v", err)
	}

	// Replacement owner after commit is refused on reconnect.
	owner.mu.Lock()
	owner.incarnation = strings.Repeat("9", 64)
	owner.mu.Unlock()
	if _, err := reconnected.RecoverGuardedOriginal(ctx, f.plan.Request.Key, f.auth, f.digest); !errors.Is(err, admission.ErrNativeOwnerFence) {
		t.Fatalf("expected ErrNativeOwnerFence on owner replacement, got %v", err)
	}
}

func TestGuardedCreatePreservesChargedBlockedStateOnIncompleteLostACK(t *testing.T) {
	ctx := context.Background()
	f, owner, source := setupGuardedCreateFixture(t, "create-lost-ack")

	if _, err := f.c.ExecuteGuardedOriginal(ctx, f.plan, f.host, f.auth, f.digest, source); !errors.Is(err, admission.ErrDispatchUnknown) {
		t.Fatalf("expected ErrDispatchUnknown on lost CREATE ACK, got %v", err)
	}
	if _, err := f.c.RecoverGuardedOriginal(ctx, f.plan.Request.Key, f.auth, f.digest); !errors.Is(err, admission.ErrGuardedStockCreateUnresolved) {
		t.Fatalf("expected ErrGuardedStockCreateUnresolved, got %v", err)
	}
	owner.mu.Lock()
	creates := owner.createCalls
	owner.mu.Unlock()
	if creates != 1 {
		t.Fatalf("expected exactly 1 CREATE call, got %d", creates)
	}
	snap, err := f.s.Snapshot(ctx)
	if err != nil || snap.Allocated.Global.Runners != 1 {
		t.Fatalf("expected reservation to remain charged at 1 runner, got %+v (err=%v)", snap.Allocated.Global, err)
	}
}

func TestGuardedOwnerReconnectKeepsTheStartupBindingReadOnly(t *testing.T) {
	f, _, _ := setupGuardedCreateFixture(t, "")
	ctx := t.Context()
	before, err := f.s.ReadBrokerGrantState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want, ok := f.c.BoundOwnerEpoch()
	if !ok {
		t.Fatal("missing startup owner binding")
	}
	pinned := f.config
	pinned.Owner.ExpectedOwnerEpoch = want.OwnerIncarnation
	pinned.Owner.ExpectedOwnerScope = want.OwnerScopeSHA256
	if _, err := NewGuarded(ctx, pinned); err != nil {
		t.Fatalf("exact installed owner pins could not reconnect: %v", err)
	}
	pinned.Owner.ExpectedOwnerEpoch = strings.Repeat("9", 64)
	if coord, err := NewGuarded(ctx, pinned); err == nil || coord != nil {
		t.Fatal("startup substituted the ledger epoch for a stale configured pin")
	}
	var readers sync.WaitGroup
	for range 4 {
		readers.Go(func() {
			got, err := f.c.VerifyOwnerReconnect(ctx)
			if err != nil || got != want {
				t.Errorf("reconnect changed or rejected the startup binding: %v", err)
			}
		})
	}
	readers.Wait()
	after, err := f.s.ReadBrokerGrantState(ctx)
	if err != nil || after.Sequence != before.Sequence {
		t.Fatalf("reconnect changed the ledger audit sequence: %v", err)
	}
}
