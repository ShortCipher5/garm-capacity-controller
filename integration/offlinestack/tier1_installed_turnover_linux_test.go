//go:build linux

package offlinestack

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeretained"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/retirementdiag"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	common "github.com/cloudbase/garm-provider-common/params"
)

const (
	tier1Controller = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	tier1PoolA      = "11111111-1111-4111-8111-111111111111"
	tier1RepoA      = "22222222-2222-4222-8222-222222222222"
	tier1PoolB      = "66666666-6666-4666-8666-666666666666"
	tier1RepoB      = "77777777-7777-4777-8777-777777777777"
	tier1Group      = "88888888-8888-4888-8888-888888888888"
)

type tier1ExecState struct {
	parent              admission.FreshNativeClaim
	create, start       admission.NativeOperationClaim
	bootstrap           admission.NativeBootstrapClaim
	retireIntent        admission.NativeRetirementIntent
	stopClaim           admission.NativeRetirementClaim
	deleteClaim         admission.NativeRetirementClaim
	createOpID          string
	startOpID           string
	stopOpID            string
	deleteOpID          string
	resourceID          string
	generation          string
	datasetGUID         string
	pidnsIno, cgroupIno uint64
	journalRecordedAt   time.Time
}

type tier1GuardedOwner struct {
	t                 *testing.T
	mu                sync.Mutex
	incarnation       string
	scopeSHA256       string
	descriptor        nativeidentity.Descriptor
	store             *admission.SQLiteStore
	authority         admission.NativeOwnerAuthority
	seq               int
	dropNextStartACK  bool
	dropNextDeleteACK bool
	replacementUUID   map[string]string
	replacementGen    map[string]string
	execs             map[string]*tier1ExecState
	byStep            map[string]*tier1ExecState
	byRetireStep      map[string]*tier1ExecState
	createCalls       int
	startCalls        int
	stopCalls         int
	deleteCalls       int
	retireReadCounts  tier1RetireReadCounts

	dropNextDeleteAcceptedGET bool
}

// tier1RetireReadCounts tracks only request phases on this synthetic owner.
type tier1RetireReadCounts struct {
	StopAccepted, StopTerminal, DeleteAccepted, DeleteTerminal int
	PhysicalAttempt, PhysicalResponse                          int
	DeleteTerminalEncodeOK, DeleteTerminalCanceled             int
}

func tier1HexUUID(seq int) string {
	return fmt.Sprintf("%08x-1111-4111-8111-%012x", seq, seq)
}

func tier1Hash64(s string) bool {
	raw, err := hex.DecodeString(s)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == s
}

func (o *tier1GuardedOwner) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()

	w.Header().Set(nativeidentity.OwnerEpochHeader, o.incarnation)
	w.Header().Set(nativeidentity.OwnerEpochScopeHeader, o.scopeSHA256)

	if r.URL.Path == "/test/auth" {
		auth, err := admission.AuthenticateNativeOwner(r.TLS)
		if err != nil {
			o.t.Error(err)
		}
		o.authority = auth
		w.WriteHeader(204)
		return
	}
	if r.URL.Path == nativeidentity.OwnerEpochPath {
		ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		if !tier1Hash64(ch) {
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
			Challenge:           ch,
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
		claim, err := o.store.ClaimNativeCreate(r.Context(), o.authority, parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		o.seq++
		n := o.seq
		st := &tier1ExecState{
			parent:      parent,
			create:      claim,
			createOpID:  tier1HexUUID(n*10 + 1),
			startOpID:   tier1HexUUID(n*10 + 2),
			stopOpID:    tier1HexUUID(n*10 + 3),
			deleteOpID:  tier1HexUUID(n*10 + 4),
			resourceID:  tier1HexUUID(n*10 + 5),
			generation:  tier1HexUUID(n*10 + 6),
			datasetGUID: fmt.Sprintf("%d", 90000+n),
			pidnsIno:    uint64(4026532000 + n),
			cgroupIno:   uint64(820000 + n),
		}
		o.execs[parent.Envelope.PermitID] = st
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		return
	}

	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/bootstrap")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, err := o.store.ClaimNativeBootstrap(r.Context(), o.authority, st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.bootstrap = claim
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
		return
	}

	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/start") {
		o.startCalls++
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/start")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim, err := o.store.ClaimNativeStart(r.Context(), o.authority, st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.start = claim
		o.byStep[claim.ID] = st
		if o.dropNextStartACK {
			o.dropNextStartACK = false
			w.WriteHeader(500)
			return
		}
		w.WriteHeader(201)
		json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
		return
	}

	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/recovery") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/recovery")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		rec := nativeidentity.ExecutionRecoveryRecord{
			PermitID: st.parent.Envelope.PermitID, EnvelopeDigest: st.parent.EnvelopeDigest,
			ParentClaimID: st.parent.ClaimID, DomainID: st.parent.Envelope.DomainID,
			PolicyDigest: st.parent.Envelope.PolicyDigest, OwnerIncarnation: o.incarnation,
			OwnerScopeSHA256: o.scopeSHA256, NativeName: st.parent.Envelope.NativeName,
			CreateOutcome: "absent", BootstrapOutcome: "absent", StartOutcome: "absent",
		}
		if st.create.ID != "" {
			rec.CreateStepClaimID = st.create.ID
			rec.CreateOutcome = "succeeded"
		}
		if st.bootstrap.ID != "" {
			rec.BootstrapClaimID = st.bootstrap.ID
			rec.BootstrapOutcome = "verified"
		}
		if st.start.ID != "" {
			rec.StartStepClaimID = st.start.ID
			rec.StartOutcome = "succeeded"
		}
		json.NewEncoder(w).Encode(rec)
		return
	}

	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/current-incarnation") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/current-incarnation")
		ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		st := o.execs[permit]
		if !tier1Hash64(ch) || st == nil || st.start.ID == "" {
			w.WriteHeader(409)
			return
		}
		liveUUID := st.resourceID
		if rep := o.replacementUUID[permit]; rep != "" {
			liveUUID = rep
		}
		liveGen := st.generation
		if rep := o.replacementGen[permit]; rep != "" {
			liveGen = rep
		}
		p := st.parent.Envelope
		json.NewEncoder(w).Encode(nativeidentity.CurrentIncarnationRecord{
			PermitID: p.PermitID, DomainID: p.DomainID, PolicyDigest: p.PolicyDigest,
			OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
			NativeName: p.NativeName, CreateOperationID: st.createOpID, StartOperationID: st.startOpID,
			ResourceID: liveUUID, Generation: liveGen, StorageBackend: "zfs",
			Dataset: "private/containers/" + p.NativeName, DatasetGUID: st.datasetGUID,
			PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
			ContainerState: "running", Challenge: ch,
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/journal") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/journal")
		st := o.execs[permit]
		if st == nil || st.journalRecordedAt.IsZero() {
			w.WriteHeader(503)
			return
		}
		p := st.parent.Envelope
		json.NewEncoder(w).Encode(nativeidentity.ProtectedJournalRecord{
			PermitID: p.PermitID, EnvelopeDigest: st.parent.EnvelopeDigest,
			DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			ResourceID: st.resourceID, ImageFingerprint: p.Execution.Fingerprint,
			InitSHA256: strings.Repeat("3", 64), State: "process_tree_exited_unqualified",
			RecordAt: st.journalRecordedAt, GuestNetworkClosed: true, ExitCode: 0,
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/bootstraps/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/bootstraps/")
		st := o.byStep[id]
		if st == nil || st.bootstrap.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.bootstrap.Plan
		json.NewEncoder(w).Encode(nativeidentity.BootstrapRecord{
			ClaimID: st.bootstrap.ID, PlanDigest: st.bootstrap.PlanDigest,
			PermitID: p.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ParentClaimID,
			DomainID: p.DomainID, PolicyDigest: p.PolicyDigest, NativeName: p.NativeName,
			ResourceID: p.ResourceID, ImageFingerprint: p.ImageFingerprint, Outcome: "verified",
			LaunchSHA256: p.LaunchSHA256, LaunchBytes: p.LaunchBytes, JITSHA256: p.JITSHA256, JITBytes: p.JITBytes,
			LaunchMode: "0600", LaunchType: "file", JITMode: "0600", JITType: "file",
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/operations/") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/native/operations/")
		terminal := strings.HasSuffix(rest, "/terminal")
		id := strings.TrimSuffix(rest, "/terminal")
		st := o.byStep[id]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim := st.create
		opID := st.createOpID
		if id == st.start.ID {
			claim = st.start
			opID = st.startOpID
		}
		outcome := "accepted"
		rid := ""
		if claim.Step == admission.NativeStart || terminal {
			rid = st.resourceID
		}
		if terminal {
			outcome = "succeeded"
		}
		json.NewEncoder(w).Encode(nativeidentity.OperationRecord{
			PermitID: claim.PermitID, EnvelopeDigest: claim.EnvelopeDigest, ParentClaimID: claim.ParentClaimID,
			Step: claim.Step, StepClaimID: claim.ID, DomainID: st.parent.Envelope.DomainID,
			PolicyDigest: st.parent.Envelope.PolicyDigest, NativeName: st.parent.Envelope.NativeName,
			OperationID: opID, Outcome: outcome, ResourceID: rid,
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/quotas/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/quotas/")
		st := o.byStep[id]
		if st == nil || st.create.ID != id {
			w.WriteHeader(404)
			return
		}
		env := st.parent.Envelope
		bytes := env.Resources.Disk * (1 << 20)
		json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{
			PermitID: st.create.PermitID, EnvelopeDigest: st.create.EnvelopeDigest, ParentClaimID: st.create.ParentClaimID,
			CreateStepClaimID: st.create.ID, DomainID: env.DomainID, PolicyDigest: env.PolicyDigest,
			NativeName: env.NativeName, ResourceID: st.resourceID, CreateOperationID: st.createOpID,
			Backend: "zfs", Dataset: "private/containers/" + env.NativeName, DatasetGUID: st.datasetGUID,
			QuotaKind: "quota", RequestedBytes: bytes, EnforcedBytes: bytes, InstanceState: "stopped",
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/identities/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/identities/")
		st := o.byStep[id]
		if st == nil || st.start.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.parent
		json.NewEncoder(w).Encode(nativeidentity.IdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest, NativeName: p.Envelope.NativeName,
			CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
			StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
			ResourceID: st.resourceID, Generation: st.generation, DatasetGUID: st.datasetGUID,
		})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/physical-identities/") {
		id := strings.TrimPrefix(r.URL.Path, "/v1/native/physical-identities/")
		st := o.byStep[id]
		if st == nil || st.start.ID != id {
			w.WriteHeader(404)
			return
		}
		p := st.parent
		json.NewEncoder(w).Encode(nativeidentity.PhysicalIdentityRecord{
			PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
			DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
			OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
			NativeName: p.Envelope.NativeName, CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
			StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
			ResourceID: st.resourceID, Generation: st.generation,
			StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: st.datasetGUID,
			PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
		})
		return
	}

	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/retire-stop") || strings.HasSuffix(r.URL.Path, "/retire-delete")) {
		step := admission.NativeRetireStop
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-stop")
		if strings.HasSuffix(r.URL.Path, "/retire-delete") {
			step = admission.NativeRetireDelete
			permit = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-delete")
			o.deleteCalls++
		} else {
			o.stopCalls++
		}
		st := o.execs[permit]
		if st == nil || o.replacementUUID[permit] != "" || o.replacementGen[permit] != "" {
			w.WriteHeader(409)
			return
		}
		var in admission.NativeRetirementIntent
		if json.NewDecoder(r.Body).Decode(&in) != nil {
			w.WriteHeader(400)
			return
		}
		rawIntent, _ := json.Marshal(in)
		claim, err := o.store.ClaimNativeRetirement(r.Context(), o.authority, in.PermitID, nativeidentity.Fingerprint(rawIntent), step)
		if err != nil {
			w.WriteHeader(409)
			return
		}
		st.retireIntent = in
		o.byRetireStep[claim.ID] = st
		if step == admission.NativeRetireStop {
			st.stopClaim = claim
		} else {
			st.deleteClaim = claim
			if o.dropNextDeleteACK {
				o.dropNextDeleteACK = false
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
			o.retireReadCounts.PhysicalAttempt++
			claimID := strings.TrimSuffix(rest, "/physical-proof")
			ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			st := o.byRetireStep[claimID]
			if !tier1Hash64(ch) || st == nil || st.deleteClaim.ID != claimID {
				w.WriteHeader(409)
				return
			}
			now := time.Now().UTC()
			p := st.parent
			in := st.retireIntent
			delRec := nativeidentity.RetirementOperationRecord{
				PermitID: in.PermitID, IntentDigest: st.deleteClaim.IntentDigest, ClaimID: st.deleteClaim.ID,
				RequestDigest: st.deleteClaim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
				NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
				DatasetGUID: in.DatasetGUID, Step: admission.NativeRetireDelete, OperationID: st.deleteOpID, Outcome: "succeeded",
			}
			origRec := nativeidentity.PhysicalIdentityRecord{
				PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
				DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				NativeName: p.Envelope.NativeName, CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
				StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
				ResourceID: st.resourceID, Generation: st.generation,
				StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: st.datasetGUID,
				PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
			}
			o.retireReadCounts.PhysicalResponse++
			json.NewEncoder(w).Encode(nativeretained.PhysicalProofDescriptor{
				Version: nativeretained.PhysicalProofVersion, Challenge: ch, IssuedAt: now,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				Owner: o.descriptor, Original: origRec, Delete: delRec, StorageBackend: "zfs",
				CgroupInode: st.cgroupIno, CgroupRemoved: true, CgroupObservedAt: now,
				NamespaceInode: st.pidnsIno, NamespaceTerminated: true, NamespaceObservedAt: now,
				InstanceAbsent: true, InstanceObservedAt: now,
				DatasetIdentityAbsent: true, DatasetObservedAt: now, StorageObservedAt: now,
				RootGUID: "111", RootQuotaBytes: 16 << 30, RootUsedBytes: 1 << 20, RootAvailableBytes: 15 << 30,
				PoolGUID: "222", PoolLoadGUID: "333", PoolFreeingBytes: 0,
				PoolAllocatedBytes: 1 << 20, PoolFreeBytes: 31 << 30, PoolSizeBytes: 32 << 30,
			})
			return
		}
		terminal := strings.HasSuffix(rest, "/terminal")
		claimID := strings.TrimSuffix(rest, "/terminal")
		st := o.byRetireStep[claimID]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		claim := st.stopClaim
		opID := st.stopOpID
		if claimID == st.deleteClaim.ID {
			claim = st.deleteClaim
			opID = st.deleteOpID
			if terminal {
				o.retireReadCounts.DeleteTerminal++
			} else {
				o.retireReadCounts.DeleteAccepted++
				if o.dropNextDeleteAcceptedGET {
					o.dropNextDeleteAcceptedGET = false
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
			}
		} else if terminal {
			o.retireReadCounts.StopTerminal++
		} else {
			o.retireReadCounts.StopAccepted++
		}
		outcome := "accepted"
		if terminal {
			outcome = "succeeded"
		}
		in := st.retireIntent
		encodeErr := json.NewEncoder(w).Encode(nativeidentity.RetirementOperationRecord{
			PermitID: in.PermitID, IntentDigest: claim.IntentDigest, ClaimID: claim.ID,
			RequestDigest: claim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
			NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
			DatasetGUID: in.DatasetGUID, Step: claim.Step, OperationID: opID, Outcome: outcome,
		})
		if terminal && claim.Step == admission.NativeRetireDelete {
			if encodeErr == nil {
				o.retireReadCounts.DeleteTerminalEncodeOK++
			}
			if r.Context().Err() != nil {
				o.retireReadCounts.DeleteTerminalCanceled++
			}
		}
		return
	}
	w.WriteHeader(404)
}

func tier1RPCServer(t *testing.T, handler http.Handler) (*httptest.Server, *tls.Config, *tls.Config, string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tier1-rpc-ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(caCert)

	mint := func(serial int64, isClient bool) tls.Certificate {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		usage := x509.ExtKeyUsageServerAuth
		if isClient {
			usage = x509.ExtKeyUsageClientAuth
		}
		tpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: fmt.Sprintf("leaf-%d", serial)},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage},
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, caCert, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: k}
	}

	srv := httptest.NewUnstartedServer(handler)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{mint(2, false)},
		ClientCAs:    roots,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	leafA := mint(3, true)
	leafB := mint(4, true)
	leafBase := mint(5, true)
	return srv,
		&tls.Config{RootCAs: roots, Certificates: []tls.Certificate{leafA}, MinVersion: tls.VersionTLS13},
		&tls.Config{RootCAs: roots, Certificates: []tls.Certificate{leafB}, MinVersion: tls.VersionTLS13},
		nativeidentity.Fingerprint(leafBase.Certificate[0])
}

func TestTier1InstalledTwoRepoSharedCapOneTurnoverWithRecoveryAndFences(t *testing.T) {
	ctx := context.Background()

	owner := &tier1GuardedOwner{
		t:               t,
		incarnation:     strings.Repeat("7", 64),
		scopeSHA256:     strings.Repeat("8", 64),
		replacementUUID: map[string]string{},
		replacementGen:  map[string]string{},
		execs:           map[string]*tier1ExecState{},
		byStep:          map[string]*tier1ExecState{},
		byRetireStep:    map[string]*tier1ExecState{},
	}
	ownerServer, controllerTLS, ownerClientTLS := testsupport.NativeTLS(t, http.HandlerFunc(owner.serve))
	domain := strings.Repeat("a", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	image := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	poolSpec := nativeapi.Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &image,
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: tier1Controller, Host: "a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{tier1PoolA: poolSpec, tier1PoolB: poolSpec},
	})
	if err != nil {
		t.Fatal(err)
	}
	owner.descriptor = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(ownerServer.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerClientTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "tier1-owner",
		NativeServerVersion: "6.0.4",
	}
	ownerEndpoint := nativeidentity.Configuration{
		Endpoint: ownerServer.URL, TLS: controllerTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: owner.descriptor.OwnerServerLeaf, OwnerClientLeaf: owner.descriptor.OwnerClientLeaf,
	}

	// Host and pool budgets fit 2 runners easily; ONLY the shared group runner limit (1) caps concurrency.
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	cfg := admission.Config{
		Global: budget,
		Hosts:  map[string]admission.Host{"a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			tier1PoolA: {Budget: budget, Hosts: []string{"a"}},
			tier1PoolB: {Budget: budget, Hosts: []string{"a"}},
		},
		MaxObservationAge: time.Hour,
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "tier1.db")
	store, err := admission.OpenSQLite(dbPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { store.Close() })
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	if err := admission.PrepareGuardedTier1SQLiteFile(ctx, dbPath); err != nil {
		t.Fatalf("PrepareGuardedTier1SQLiteFile failed: %v", err)
	}
	store, err = admission.OpenSQLite(dbPath, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	owner.store = store

	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, ownerEndpoint)
	if err != nil {
		t.Fatal(err)
	}
	measuredHost, err := admission.ObservedNativeHostBinding("a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.BindHostIdentities(ctx, fence, []admission.HostBinding{measuredHost}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := store.LookupHostBinding(ctx, "a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: tier1Controller, Host: "a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: ownerEndpoint.OwnerClientLeaf, OwnerServerLeaf: ownerEndpoint.OwnerServerLeaf,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

	tr := &http.Transport{TLSClientConfig: ownerClientTLS, DisableKeepAlives: true}
	resp, err := (&http.Client{Transport: tr}).Get(ownerServer.URL + "/test/auth")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	tr.CloseIdleConnections()

	// Preconfigured fixed isolated pool labels on stock GARM (zero dynamic pool-settings or label writes).
	poolAJSON := map[string]any{
		"id": tier1PoolA, "repo_id": tier1RepoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a-isolated"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	poolBJSON := map[string]any{
		"id": tier1PoolB, "repo_id": tier1RepoB, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-b-isolated"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	var garmMu sync.Mutex
	var jobAQueued, jobBQueued bool
	var runnerACreated, runnerBCreated bool
	jobAQueued = true

	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		garmMu.Lock()
		defer garmMu.Unlock()
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, tier1Controller)
		if strings.HasPrefix(r.URL.Path, "/api/v1/pools") && r.Method != http.MethodGet {
			t.Errorf("forbidden dynamic GARM pool mutation: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(405)
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/v1/managed/metadata/") {
			rest := strings.TrimPrefix(r.URL.Path, "/v1/managed/metadata/")
			var body map[string]string
			if json.NewDecoder(r.Body).Decode(&body) != nil || body["instance_token"] != "instance-secret" {
				w.WriteHeader(401)
				return
			}
			switch {
			case strings.HasPrefix(rest, tier1PoolA+"/runner-a/"):
				kind := strings.TrimPrefix(rest, tier1PoolA+"/runner-a/")
				if kind == "runner" {
					fmt.Fprint(w, `{"agentId":777,"agentName":"runner-a","gitHubUrl":"https://github.com/example/private-repo-a","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
					return
				}
			case strings.HasPrefix(rest, tier1PoolB+"/runner-b/"):
				kind := strings.TrimPrefix(rest, tier1PoolB+"/runner-b/")
				if kind == "runner" {
					fmt.Fprint(w, `{"agentId":888,"agentName":"runner-b","gitHubUrl":"https://github.com/example/private-repo-b","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
					return
				}
			}
			if strings.HasSuffix(rest, "/credentials") {
				fmt.Fprint(w, `{"scheme":"OAuth","secret":"fixture"}`)
				return
			}
			if strings.HasSuffix(rest, "/credentials_rsaparams") {
				fmt.Fprint(w, `{"D":"fixture"}`)
				return
			}
			w.WriteHeader(404)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			json.NewEncoder(w).Encode([]any{poolAJSON, poolBJSON})
		case "/api/v1/pools/" + tier1PoolA:
			json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + tier1PoolB:
			json.NewEncoder(w).Encode(poolBJSON)
		case "/api/v1/jobs":
			var jobs []any
			if jobAQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 1001, "repo_id": tier1RepoA, "status": "queued",
					"labels":     []string{"self-hosted", "linux", "x64", "repo-a-isolated"},
					"created_at": time.Now().Add(-2 * time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			if jobBQueued {
				jobs = append(jobs, map[string]any{
					"workflow_job_id": 2002, "repo_id": tier1RepoB, "status": "queued",
					"labels":     []string{"self-hosted", "linux", "x64", "repo-b-isolated"},
					"created_at": time.Now().Add(-time.Minute), "locked_by": "00000000-0000-0000-0000-000000000000",
				})
			}
			if jobs == nil {
				jobs = []any{}
			}
			json.NewEncoder(w).Encode(jobs)
		case "/api/v1/instances":
			var instances []any
			if runnerACreated {
				instances = append(instances, map[string]any{
					"id": "99999999-9999-4999-8999-111111111111", "name": "runner-a", "pool_id": tier1PoolA,
					"provider_name": "stock", "agent_id": 777, "status": "creating", "runner_status": "pending",
				})
			}
			if runnerBCreated {
				instances = append(instances, map[string]any{
					"id": "99999999-9999-4999-8999-222222222222", "name": "runner-b", "pool_id": tier1PoolB,
					"provider_name": "stock", "agent_id": 888, "status": "creating", "runner_status": "pending",
				})
			}
			if instances == nil {
				instances = []any{}
			}
			json.NewEncoder(w).Encode(instances)
		default:
			w.WriteHeader(404)
		}
	}))
	sourceSPKI := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(sourceSPKI[:])

	var rpcHandler atomic.Value
	var nextReleaseTrace atomic.Pointer[httptrace.ClientTrace]
	var nextRetirementPhase atomic.Pointer[retirementdiag.Trace]
	rpcSrv, clientTLSA, clientTLSB, baseFingerprint := tier1RPCServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if trace := nextReleaseTrace.Swap(nil); trace != nil {
			r = r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
		}
		if trace := nextRetirementPhase.Swap(nil); trace != nil {
			r = r.WithContext(retirementdiag.Bind(r.Context(), trace))
		}
		rpcHandler.Load().(http.Handler).ServeHTTP(w, r)
	}))
	fpA := nativeidentity.Fingerprint(clientTLSA.Certificates[0].Certificate[0])
	fpB := nativeidentity.Fingerprint(clientTLSB.Certificates[0].Certificate[0])
	authA := admission.StockProviderAuthority{Controller: tier1Controller, PoolID: tier1PoolA, ProviderName: "stock", ClientFingerprint: fpA}
	authB := admission.StockProviderAuthority{Controller: tier1Controller, PoolID: tier1PoolB, ProviderName: "stock", ClientFingerprint: fpB}

	ownershipA := stockidentity.Configuration{Endpoint: stockSrv.URL, Provider: "stock", Pool: tier1PoolA, TLS: stockTrust, ManagedServerKeyPin: sourcePin, ManagedControllerID: tier1Controller}
	ownershipB := stockidentity.Configuration{Endpoint: stockSrv.URL, Provider: "stock", Pool: tier1PoolB, TLS: stockTrust, ManagedServerKeyPin: sourcePin, ManagedControllerID: tier1Controller}
	obsPoolA, err := stockidentity.Observe(ctx, ownershipA)
	if err != nil {
		t.Fatal(err)
	}
	obsPoolB, err := stockidentity.Observe(ctx, ownershipB)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	execImg := admission.ExecutionImage{
		Controller: tier1Controller, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	for _, item := range []struct {
		obs  stockidentity.Observation
		auth admission.StockProviderAuthority
	}{{obsPoolA, authA}, {obsPoolB, authB}} {
		if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
			SourceIdentity: item.obs.SourceIdentity(), SizeProfile: "small", Authority: item.auth, Execution: execImg,
		}, item.obs, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
			t.Fatal(err)
		}
	}

	// Shared group cap = 1 runner, while CPU (2000) & RAM (2048) fit both 1000/1024 runners.
	if err := store.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: tier1RepoA, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: tier1PoolA, MaxRunners: 2}}},
			{ID: tier1RepoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: tier1PoolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: tier1Group, Name: "tier1-shared-cap-one",
			Hosts: []string{"a"}, Repositories: []string{tier1RepoA, tier1RepoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}

	metaA, err := stockjit.NewManaged(ctx, stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: tier1Controller, PoolID: tier1PoolA, GitHubURL: "https://github.com/example/private-repo-a"}, ownershipA)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metaA.Close)
	metaB, err := stockjit.NewManaged(ctx, stockjit.Policy{MetadataURL: "https://stock.invalid/api/v1/metadata", ControllerID: tier1Controller, PoolID: tier1PoolB, GitHubURL: "https://github.com/example/private-repo-b"}, ownershipB)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(metaB.Close)

	buildStack := func(s *admission.SQLiteStore) *gateway.NativeStock {
		hostCfg := nativecontroller.Configuration{
			Store: s, Policy: policy, Owner: ownerEndpoint, DomainBindingSequence: domainBinding.Sequence,
			PollInterval: 10 * time.Millisecond, TerminalTimeout: time.Second, RequireOwnerEpoch: true,
		}
		ns, err := gateway.NewGuardedNativeStock(ctx, s, tier1Controller, map[string]gateway.NativeStockPool{
			tier1PoolA: {Metadata: metaA, Ownership: ownershipA, Hosts: map[string]nativecontroller.Configuration{"a": hostCfg}},
			tier1PoolB: {Metadata: metaB, Ownership: ownershipB, Hosts: map[string]nativecontroller.Configuration{"a": hostCfg}},
		})
		if err != nil {
			t.Fatalf("NewGuardedNativeStock failed: %v", err)
		}
		pp := gateway.PoolPolicy{
			Host: "a", SizeProfile: "small", Flavor: "small", Image: "prebuilt",
			Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: common.Amd64,
		}
		baseFacade, err := gateway.New(ctx, s, tier1Controller, map[string]gateway.PoolPolicy{
			tier1PoolA: pp,
			tier1PoolB: pp,
		}, map[string]gateway.Backend{"a": struct{ gateway.Backend }{}})
		if err != nil {
			t.Fatal(err)
		}
		baseRPC, err := gatewayrpc.NewHandler(baseFacade, []string{baseFingerprint}, false)
		if err != nil {
			t.Fatal(err)
		}
		stockRPC, err := gatewayrpc.NewGuardedNativeStockHandler(baseRPC, ns, []gatewayrpc.StockScope{
			{Controller: tier1Controller, PoolID: tier1PoolA, ProviderName: "stock", ClientFingerprint: fpA},
			{Controller: tier1Controller, PoolID: tier1PoolB, ProviderName: "stock", ClientFingerprint: fpB},
		})
		if err != nil {
			t.Fatal(err)
		}
		rpcHandler.Store(stockRPC)
		return ns
	}
	nativeBridge := buildStack(store)

	rpcClientA, err := gatewayrpc.NewClient(rpcSrv.URL, clientTLSA)
	if err != nil {
		t.Fatal(err)
	}
	rpcClientB, err := gatewayrpc.NewClient(rpcSrv.URL, clientTLSB)
	if err != nil {
		t.Fatal(err)
	}

	demandClient, err := garmapi.NewManagedDemand(stockSrv.URL, sourcePin, tier1Controller, stockTrust, []string{"stock"}, []string{tier1RepoA, tier1RepoB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(demandClient.Close)
	brokerOpts := capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 10}

	// === STEP 1: Admit Repo A & recover lost START ACK across controller restart ===
	cycleA, err := brokerinput.GrantCycleWithSharedCapEvidence(ctx, store, demandClient, brokerOpts, time.Minute, "")
	if err != nil || len(cycleA.Cycle.Grants) != 1 || cycleA.Cycle.Grants[0].Spec.Authority != authA {
		t.Fatalf("expected 1 grant for Repo A, got %+v (err=%v)", cycleA, err)
	}

	garmMu.Lock()
	jobAQueued = false
	runnerACreated = true
	garmMu.Unlock()
	owner.mu.Lock()
	owner.dropNextStartACK = true
	owner.mu.Unlock()

	bootstrap := func(name, pool, repository string) common.BootstrapInstance {
		osType, arch := string(common.Linux), string(common.Amd64)
		toolURL := "https://stock.invalid/fixture/actions-runner-linux-x64.tar.gz"
		toolName, toolSHA := "actions-runner-linux-x64.tar.gz", strings.Repeat("d", 64)
		b := common.BootstrapInstance{
			Name: name, PoolID: pool, Flavor: "small", Image: "prebuilt",
			OSType: common.Linux, OSArch: common.Amd64, JitConfigEnabled: true,
			RepoURL: repository, CallbackURL: "https://stock.invalid/api/v1/callbacks",
			MetadataURL: "https://stock.invalid/api/v1/metadata", InstanceToken: "instance-secret",
			Tools: []common.RunnerApplicationDownload{{
				OS: &osType, Architecture: &arch, DownloadURL: &toolURL, Filename: &toolName, SHA256Checksum: &toolSHA,
			}},
		}
		if _, err := gateway.StockCommandDigest(tier1Controller, "stock", b); err != nil {
			t.Fatalf("fixture has invalid stock command identity for %s: %v", name, err)
		}
		return b
	}
	bootA := bootstrap("runner-a", tier1PoolA, "https://github.com/example/private-repo-a")
	if _, err := rpcClientA.CreateNativeStockProvider(ctx, bootA); err == nil {
		t.Fatal("expected lost START ACK to return RPC error")
	}

	owner.mu.Lock()
	createCalls, startCalls, missedACK := owner.createCalls, owner.startCalls, !owner.dropNextStartACK
	owner.mu.Unlock()
	if createCalls != 1 || startCalls != 1 || !missedACK {
		t.Fatalf("CREATE failed before the injected START acknowledgment loss: create=%d start=%d acknowledgment lost=%t", createCalls, startCalls, missedACK)
	}

	// Restart controller: reopen SQLite, rebuild guarded stack, and recover original A without a second CREATE.
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}
	store, err = admission.OpenSQLite(dbPath, admission.Config{})
	if err != nil {
		t.Fatal(err)
	}
	owner.mu.Lock()
	owner.store = store
	owner.mu.Unlock()
	nativeBridge = buildStack(store)

	recoveredA, err := nativeBridge.RecoverStockProviderCreate(ctx, bootA, authA)
	if err != nil {
		t.Fatalf("RecoverStockProviderCreate failed after restart: %v", err)
	}
	handleA := recoveredA.Handle.Handle
	if owner.createCalls != 1 || owner.startCalls != 1 {
		t.Fatalf("expected 1 CREATE and 1 START across recovery, got create=%d start=%d", owner.createCalls, owner.startCalls)
	}
	garmMu.Lock()
	runnerACreated = false
	jobBQueued = true
	garmMu.Unlock()

	gotInstA, err := rpcClientA.GetNativeStockProvider(ctx, gatewayrpc.NativeStockIdentity{Handle: handleA.String(), PoolID: tier1PoolA})
	if err != nil || gotInstA.ProviderID != handleA.String() || gotInstA.Status != common.InstanceRunning {
		t.Fatalf("GetNativeStockProvider failed for A: %+v (err=%v)", gotInstA, err)
	}

	// === STEP 2: Repo B refused specifically on shared group runner cap (1) while A occupies slot ===
	cycleBBlocked, err := brokerinput.GrantCycleWithSharedCapEvidence(ctx, store, demandClient, brokerOpts, time.Minute, recoveredA.Handle.RequestKey)
	if err != nil {
		t.Fatalf("GrantCycleWithSharedCapEvidence failed while B queued: %v", err)
	}
	if len(cycleBBlocked.Cycle.Grants) != 0 || len(cycleBBlocked.SharedCapDenials) != 1 {
		t.Fatalf("expected 0 grants and 1 SharedCapDenialEvidence for Repo B, got %+v", cycleBBlocked)
	}
	denial := cycleBBlocked.SharedCapDenials[0]
	if denial.ObservationKind != admission.SharedGroupCapReadOnlyObservationKind || !denial.ReadOnly || !denial.MatchesDecisionSequence ||
		denial.PoolID != tier1PoolB || denial.RepositoryID != tier1RepoB || denial.GroupID != tier1Group ||
		denial.GroupRunnerLimit != 1 || denial.ChargedGroupRunners != 1 ||
		!denial.OccupyingRunnerBound || denial.OccupyingRunner.RequestKey != recoveredA.Handle.RequestKey {
		t.Fatalf("unexpected SharedCapDenialEvidence: %+v", denial)
	}

	// === STEP 3: Refuse fallback-to-name, busy job, owner loss, and same-name replacement ===
	if _, err := rpcClientA.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: tier1Controller, Handle: "runner-a", PoolID: tier1PoolA,
	}); err == nil {
		t.Fatal("runner-name fallback handle unexpectedly accepted")
	}

	// Mock GitHub job API for Repo A (job 1001 on RunnerID 777) and Repo B (job 2002 on RunnerID 888).
	var ghMu sync.Mutex
	jobAStatus := "in_progress"
	// A GitHub job on this runner cannot precede its recovered original START record.
	startedAt := recoveredA.Physical.RecordedAt.UTC().Add(time.Nanosecond)
	completedAt := startedAt.Add(time.Nanosecond)
	var ghURL string
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghMu.Lock()
		defer ghMu.Unlock()
		switch r.URL.Path {
		case "/repos/example/private-repo-a/actions/jobs/1001":
			var concl, end any
			if jobAStatus == "completed" {
				concl = "success"
				end = completedAt
			}
			json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "run_id": 10, "run_attempt": 1, "runner_id": 777, "runner_name": "runner-a",
				"url": ghURL + r.URL.Path, "run_url": ghURL + "/repos/example/private-repo-a/actions/runs/10",
				"status": jobAStatus, "conclusion": concl, "started_at": startedAt, "completed_at": end,
			})
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(ghSrv.Close)
	ghURL = ghSrv.URL
	ghRoots := x509.NewCertPool()
	ghRoots.AddCert(ghSrv.Certificate())
	repoADesc := demandrepair.Repository{GarmID: tier1RepoA, Host: "github.com", Owner: "example", Name: "private-repo-a"}
	ghClient, err := demandrepair.NewGitHub(ghSrv.URL, "github.com", "token", func(context.Context, string) (string, error) {
		return "token", nil
	}, &tls.Config{RootCAs: ghRoots}, []demandrepair.Repository{repoADesc})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ghClient.Close)

	runnerBindingA, err := store.LookupNativeRunnerBinding(ctx, recoveredA.Physical.PermitID)
	if err != nil {
		t.Fatal(err)
	}
	_ = runnerBindingA
	garmMu.Lock()
	runnerACreated = true
	garmMu.Unlock()
	jitSourceA, err := metaA.FetchProtected(ctx, tier1Controller, bootA, image, ownershipA)
	if err != nil {
		t.Fatal(err)
	}
	garmMu.Lock()
	runnerACreated = false
	garmMu.Unlock()

	inProgObs, err := ghClient.ObserveJobLifecycle(ctx, repoADesc, 1001, jitSourceA.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordNativeJob(ctx, recoveredA.Physical.PermitID, inProgObs); err != nil {
		t.Fatal(err)
	}

	if _, reason, err := nativeBridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedBusyJob {
		t.Fatalf("expected NativeStockBlockedBusyJob while A is busy, got reason=%q err=%v", reason, err)
	}
	statusBusy, err := admission.InspectGuardedTier1SQLiteFile(ctx, dbPath)
	if err != nil || statusBusy.GroupCharged[tier1Group] != 1 || len(statusBusy.RunnerAllocations) != 1 || statusBusy.RunnerAllocations[0].State != admission.Tier1StateBlockedBusyJob {
		t.Fatalf("expected Tier1StateBlockedBusyJob in status report, got %+v (err=%v)", statusBusy, err)
	}

	// Complete Repo A's job and guest root journal.
	ghMu.Lock()
	jobAStatus = "completed"
	ghMu.Unlock()
	compObs, err := ghClient.ObserveJobLifecycle(ctx, repoADesc, 1001, jitSourceA.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := store.RecordNativeJob(ctx, recoveredA.Physical.PermitID, compObs); err != nil {
		t.Fatal(err)
	}
	owner.mu.Lock()
	owner.execs[recoveredA.Physical.PermitID].journalRecordedAt = completedAt.Add(time.Nanosecond)
	// Simulate owner replacement/loss -> must block retirement and preserve charge.
	origEpoch := owner.incarnation
	owner.incarnation = strings.Repeat("5", 64)
	owner.mu.Unlock()

	if _, reason, err := nativeBridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedOwnerFence {
		t.Fatalf("expected NativeStockBlockedOwnerFence on replaced owner, got reason=%q err=%v", reason, err)
	}

	// Restore original owner, then simulate same-name replacement on host -> must refuse without STOP/DELETE.
	owner.mu.Lock()
	owner.incarnation = origEpoch
	owner.replacementUUID[recoveredA.Physical.PermitID] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	owner.mu.Unlock()

	if _, reason, err := nativeBridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedReplacement {
		t.Fatalf("expected NativeStockBlockedReplacement on same-name replacement, got reason=%q err=%v", reason, err)
	}
	if owner.stopCalls != 0 || owner.deleteCalls != 0 {
		t.Fatalf("same-name replacement triggered STOP/DELETE: stop=%d delete=%d", owner.stopCalls, owner.deleteCalls)
	}

	// === STEP 4: Retire original A (reconciling lost DELETE ACK) and release slot ONCE ===
	owner.mu.Lock()
	delete(owner.replacementUUID, recoveredA.Physical.PermitID)
	owner.dropNextDeleteACK = true
	owner.dropNextDeleteAcceptedGET = true
	owner.mu.Unlock()

	var ownerRequestWrites, ownerResponseStarts, ownerRequestWriteErrors atomic.Uint64
	nextReleaseTrace.Store(&httptrace.ClientTrace{
		WroteRequest: func(info httptrace.WroteRequestInfo) {
			ownerRequestWrites.Add(1)
			if info.Err != nil {
				ownerRequestWriteErrors.Add(1)
			}
		},
		GotFirstResponseByte: func() { ownerResponseStarts.Add(1) },
	})
	var failedRetirement retirementdiag.Trace
	nextRetirementPhase.Store(&failedRetirement)
	releaseStart := time.Now()
	delRespA, err := rpcClientA.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: tier1Controller, Handle: handleA.String(), PoolID: tier1PoolA,
	})
	if err != nil || delRespA.Outcome != gatewayrpc.OutcomeReleased {
		elapsed := time.Since(releaseStart)
		t.Logf("synthetic DELETE diagnostic: phase=%s", failedRetirement.Failure())
		if ledger, ok := failedRetirement.LedgerFailure(); ok {
			t.Logf("synthetic DELETE ledger diagnostic: stage=%s class=%s context_done=%v", ledger.Stage, ledger.Class, ledger.ContextDone)
		}
		t.Logf("synthetic release HTTP: request_writes=%d write_errors=%d response_starts=%d",
			ownerRequestWrites.Load(), ownerRequestWriteErrors.Load(), ownerResponseStarts.Load())
		owner.mu.Lock()
		stopPOST, deletePOST, ackDropArmed := owner.stopCalls, owner.deleteCalls, owner.dropNextDeleteACK
		reads := owner.retireReadCounts
		owner.mu.Unlock()

		// Successful runs exercise exactly the original actions and assertions.
		// Only a failed fixture observes sanitized durable phases; it never retries.
		diag, cancel := context.WithTimeout(ctx, 5*time.Second)
		permit := recoveredA.Physical.PermitID
		stopPhase := tier1FixtureRetirementPhase(diag, store, permit, admission.NativeRetireStop)
		deletePhase := tier1FixtureRetirementPhase(diag, store, permit, admission.NativeRetireDelete)
		_, released, releaseErr := store.LookupGuardedOriginalStockRelease(diag, authA, handleA)
		cancel()
		t.Logf("synthetic retirement failure: elapsed=%s stop_post=%d delete_post=%d ack_drop_armed=%v reads=%+v stored_stop=%s stored_delete=%s released=%v release_lookup_ok=%v",
			elapsed, stopPOST, deletePOST, ackDropArmed, reads, stopPhase, deletePhase, released, releaseErr == nil)
		t.Fatalf("expected OutcomeReleased for drained original A, got %+v (err=%v)", delRespA, err)
	}
	if owner.stopCalls != 1 || owner.deleteCalls != 1 {
		t.Fatalf("expected 1 STOP and 1 DELETE across lost-ACK reconciliation, got stop=%d delete=%d", owner.stopCalls, owner.deleteCalls)
	}

	statusReleased, err := admission.InspectGuardedTier1SQLiteFile(ctx, dbPath)
	if err != nil || statusReleased.GroupCharged[tier1Group] != 0 || statusReleased.RunnerAllocations[0].State != admission.Tier1StateReleasedOnce {
		t.Fatalf("expected group charge 0 and Tier1StateReleasedOnce after A release, got %+v (err=%v)", statusReleased, err)
	}

	// Post-release lost-ACK retry returns OutcomeAlreadyReleased without double-crediting.
	delRetryA, err := rpcClientA.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: tier1Controller, Handle: handleA.String(), PoolID: tier1PoolA,
	})
	if err != nil || delRetryA.Outcome != gatewayrpc.OutcomeAlreadyReleased {
		t.Fatalf("expected OutcomeAlreadyReleased on post-release retry, got %+v (err=%v)", delRetryA, err)
	}

	// === STEP 5: Admit Repo B into the freed single shared slot ===
	cycleBAdmitted, err := brokerinput.GrantCycleWithSharedCapEvidence(ctx, store, demandClient, brokerOpts, time.Minute, "")
	if err != nil || len(cycleBAdmitted.Cycle.Grants) != 1 || cycleBAdmitted.Cycle.Grants[0].Spec.Authority != authB {
		t.Fatalf("expected 1 grant for Repo B after A's release, got %+v (err=%v)", cycleBAdmitted, err)
	}

	garmMu.Lock()
	jobBQueued = false
	runnerBCreated = true
	garmMu.Unlock()

	bootB := bootstrap("runner-b", tier1PoolB, "https://github.com/example/private-repo-b")
	instB, err := rpcClientB.CreateNativeStockProvider(ctx, bootB)
	if err != nil || instB.Status != common.InstanceRunning {
		t.Fatalf("CreateNativeStockProvider failed for Repo B: %+v (err=%v)", instB, err)
	}
	handleB, err := stockhandle.Parse(instB.ProviderID)
	if err != nil || handleB == handleA {
		t.Fatalf("invalid or duplicate handle for B: %q (err=%v)", instB.ProviderID, err)
	}

	statusBHeld, err := admission.InspectGuardedTier1SQLiteFile(ctx, dbPath)
	if err != nil || statusBHeld.GroupCharged[tier1Group] != 1 || statusBHeld.GlobalRunners != 1 {
		t.Fatalf("expected group charge 1 -> 0 -> 1 with Repo B active, got %+v (err=%v)", statusBHeld, err)
	}

	// Replaying A's delete/release after B holds the slot NEVER releases B's charge.
	delReplayAfterB, err := rpcClientA.DeleteNativeStockProvider(ctx, gatewayrpc.NativeStockDeletionRequest{
		Controller: tier1Controller, Handle: handleA.String(), PoolID: tier1PoolA,
	})
	if err != nil || delReplayAfterB.Outcome != gatewayrpc.OutcomeAlreadyReleased {
		t.Fatalf("expected OutcomeAlreadyReleased on stale A delete replay, got %+v (err=%v)", delReplayAfterB, err)
	}
	snapFinal, err := store.Snapshot(ctx)
	if err != nil || snapFinal.Allocated.Global.Runners != 1 {
		t.Fatalf("stale A delete replay altered Repo B's charged slot: %+v (err=%v)", snapFinal.Allocated.Global, err)
	}
	_ = errors.New
}

func tier1FixtureRetirementPhase(ctx context.Context, store *admission.SQLiteStore, permit, step string) string {
	claim, err := store.LookupNativeRetirementClaim(ctx, permit, step)
	if errors.Is(err, sql.ErrNoRows) {
		return "no-saved-claim"
	}
	if err != nil {
		return "claim-read-refused"
	}
	for _, phase := range []string{"succeeded", "failed", "unknown", "accepted"} {
		_, err := store.LookupNativeRetirementReceipt(ctx, claim.ID, phase)
		if err == nil {
			return phase
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "receipt-read-refused"
		}
	}
	return "claim-only"
}
