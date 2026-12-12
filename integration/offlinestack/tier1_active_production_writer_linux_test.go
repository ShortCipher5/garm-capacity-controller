//go:build linux

package offlinestack

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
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
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	common "github.com/cloudbase/garm-provider-common/params"
)

type activeStackPKI struct {
	caCert *x509.Certificate
	caDER  []byte
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newActiveStackPKI(t *testing.T) *activeStackPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tier1-active-stack-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &activeStackPKI{caCert: cert, caDER: der, caKey: key, roots: roots, serial: 1}
}

func (p *activeStackPKI) mint(t *testing.T, cn string, client bool) (*tls.Config, string) {
	t.Helper()
	p.serial++
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		RootCAs:      p.roots.Clone(),
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, p.caDER}, PrivateKey: k}},
		MinVersion:   tls.VersionTLS13,
	}
	return cfg, tier1writer.LeafFingerprint(leaf)
}

// activeRPCOwner is a test-boundary guarded native host owner that NEVER opens
// the canonical SQLite ledger. Every execution, create, bootstrap, start, and
// retirement claim is authenticated over real TLS 1.3 mTLS RPC against
// tier1writer.Server's /v1/native/claims* endpoints.
type activeBlockedProofRead struct {
	permit, claim, operation, resource string
}

type activeRPCOwner struct {
	t                  *testing.T
	mu                 sync.Mutex
	writerURL          string
	claimHTTP          *http.Client
	incarnation        string
	scopeSHA256        string
	descriptor         nativeidentity.Descriptor
	custody            *fixtureRetirementCustody
	seq                int
	dropNextStartACK   bool
	dropNextDeleteACK  bool
	deleteACKDrops     int
	blockedProofPermit string
	blockedProofReads  int
	lastBlockedProof   activeBlockedProofRead
	replacementUUID    map[string]string
	replacementGen     map[string]string
	execs              map[string]*tier1ExecState
	byStep             map[string]*tier1ExecState
	byRetireStep       map[string]*tier1ExecState
	createCalls        int
	startCalls         int
	stopCalls          int
	deleteCalls        int
}

func (o *activeRPCOwner) postClaim(ctx context.Context, route string, body any, out any) error {
	raw, err := json.Marshal(body)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, o.writerURL+route, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := o.claimHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return fmt.Errorf("owner claim %s refused: status %d", route, resp.StatusCode)
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (o *activeRPCOwner) originalPhysicalIdentity(st *tier1ExecState) nativeidentity.PhysicalIdentityRecord {
	p := st.parent
	return nativeidentity.PhysicalIdentityRecord{
		PermitID: p.Envelope.PermitID, EnvelopeDigest: p.EnvelopeDigest, ParentClaimID: p.ClaimID,
		DomainID: p.Envelope.DomainID, PolicyDigest: p.Envelope.PolicyDigest,
		OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
		NativeName: p.Envelope.NativeName, CreateStepClaimID: st.create.ID, CreateOperationID: st.createOpID,
		StartStepClaimID: st.start.ID, StartOperationID: st.startOpID,
		ResourceID: st.resourceID, Generation: st.generation,
		StorageBackend: "zfs", Dataset: "private/containers/" + p.Envelope.NativeName, DatasetGUID: st.datasetGUID,
		PIDNamespaceInode: st.pidnsIno, CgroupInode: st.cgroupIno,
	}
}

func (o *activeRPCOwner) serve(w http.ResponseWriter, r *http.Request) {
	o.mu.Lock()
	defer o.mu.Unlock()

	w.Header().Set(nativeidentity.OwnerEpochHeader, o.incarnation)
	w.Header().Set(nativeidentity.OwnerEpochScopeHeader, o.scopeSHA256)

	if r.URL.Path == nativeidentity.OwnerEpochPath {
		ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
		if !tier1Hash64(ch) {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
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
		_ = json.NewEncoder(w).Encode(o.descriptor)
		return
	}
	if r.Header.Get(nativeidentity.OwnerEpochHeader) != o.incarnation ||
		r.Header.Get(nativeidentity.OwnerEpochScopeHeader) != o.scopeSHA256 {
		w.WriteHeader(409)
		return
	}

	if r.Method == http.MethodGet && r.URL.Path == "/v1/native/retirement-armed" {
		o.custody.serveArmed(w, r, o.descriptor.DomainID, o.descriptor.PolicyDigest, o.incarnation, o.scopeSHA256)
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
		var parent admission.FreshNativeClaim
		if err := o.postClaim(r.Context(), tier1writer.RouteOwnerClaimExecution, struct {
			PermitID       string `json:"permit_id"`
			EnvelopeDigest string `json:"envelope_digest"`
		}{in.Envelope.PermitID, digest}, &parent); err != nil {
			w.WriteHeader(409)
			return
		}
		var claim admission.NativeOperationClaim
		if err := o.postClaim(r.Context(), tier1writer.RouteOwnerClaimCreate, struct {
			PermitID       string `json:"permit_id"`
			EnvelopeDigest string `json:"envelope_digest"`
			ParentClaimID  string `json:"parent_claim_id"`
		}{parent.Envelope.PermitID, parent.EnvelopeDigest, parent.ClaimID}, &claim); err != nil {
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
			datasetGUID: fmt.Sprintf("%d", 95000+n),
			pidnsIno:    uint64(4026533000 + n),
			cgroupIno:   uint64(830000 + n),
		}
		o.execs[parent.Envelope.PermitID] = st
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"create_step_claim_id": claim.ID})
		return
	}

	if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/bootstrap") {
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/bootstrap")
		st := o.execs[permit]
		if st == nil {
			w.WriteHeader(404)
			return
		}
		var claim admission.NativeBootstrapClaim
		if err := o.postClaim(r.Context(), tier1writer.RouteOwnerClaimBootstrap, struct {
			PermitID       string `json:"permit_id"`
			EnvelopeDigest string `json:"envelope_digest"`
			ParentClaimID  string `json:"parent_claim_id"`
		}{st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID}, &claim); err != nil {
			w.WriteHeader(409)
			return
		}
		st.bootstrap = claim
		o.byStep[claim.ID] = st
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"bootstrap_claim_id": claim.ID})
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
		var claim admission.NativeOperationClaim
		if err := o.postClaim(r.Context(), tier1writer.RouteOwnerClaimStart, struct {
			PermitID       string `json:"permit_id"`
			EnvelopeDigest string `json:"envelope_digest"`
			ParentClaimID  string `json:"parent_claim_id"`
		}{st.parent.Envelope.PermitID, st.parent.EnvelopeDigest, st.parent.ClaimID}, &claim); err != nil {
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
		_ = json.NewEncoder(w).Encode(map[string]string{"start_step_claim_id": claim.ID})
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
		_ = json.NewEncoder(w).Encode(rec)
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
		_ = json.NewEncoder(w).Encode(nativeidentity.CurrentIncarnationRecord{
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
		_ = json.NewEncoder(w).Encode(nativeidentity.ProtectedJournalRecord{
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
		_ = json.NewEncoder(w).Encode(nativeidentity.BootstrapRecord{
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
		_ = json.NewEncoder(w).Encode(nativeidentity.OperationRecord{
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
		diskBytes := env.Resources.Disk * (1 << 20)
		_ = json.NewEncoder(w).Encode(nativeidentity.QuotaRecord{
			PermitID: st.create.PermitID, EnvelopeDigest: st.create.EnvelopeDigest, ParentClaimID: st.create.ParentClaimID,
			CreateStepClaimID: st.create.ID, DomainID: env.DomainID, PolicyDigest: env.PolicyDigest,
			NativeName: env.NativeName, ResourceID: st.resourceID, CreateOperationID: st.createOpID,
			Backend: "zfs", Dataset: "private/containers/" + env.NativeName, DatasetGUID: st.datasetGUID,
			QuotaKind: "quota", RequestedBytes: diskBytes, EnforcedBytes: diskBytes, InstanceState: "stopped",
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
		_ = json.NewEncoder(w).Encode(nativeidentity.IdentityRecord{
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
		_ = json.NewEncoder(w).Encode(o.originalPhysicalIdentity(st))
		return
	}

	if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/retire-stop") || strings.HasSuffix(r.URL.Path, "/retire-delete")) {
		route := tier1writer.RouteOwnerClaimRetireStop
		permit := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-stop")
		isDelete := strings.HasSuffix(r.URL.Path, "/retire-delete")
		if isDelete {
			route = tier1writer.RouteOwnerClaimRetireDelete
			permit = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/native/executions/"), "/retire-delete")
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
		var claim admission.NativeRetirementClaim
		if err := o.postClaim(r.Context(), route, struct {
			PermitID     string `json:"permit_id"`
			IntentDigest string `json:"intent_digest"`
		}{in.PermitID, nativeidentity.Fingerprint(rawIntent)}, &claim); err != nil {
			w.WriteHeader(409)
			return
		}
		st.retireIntent = in
		o.byRetireStep[claim.ID] = st
		if !isDelete {
			o.stopCalls++
			st.stopClaim = claim
		} else {
			if err := o.custody.acceptDelete(r.Context(), o.originalPhysicalIdentity(st), in, claim, st.deleteOpID); err != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			o.deleteCalls++
			st.deleteClaim = claim
			if o.dropNextDeleteACK {
				o.dropNextDeleteACK = false
				o.deleteACKDrops++
				// The claim is already committed. Abort without writing any
				// HTTP response; authenticated history remains available.
				panic(http.ErrAbortHandler)
			}
		}
		w.WriteHeader(201)
		_ = json.NewEncoder(w).Encode(map[string]string{"retirement_claim_id": claim.ID})
		return
	}

	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/v1/native/retirement-operations/") {
		rest := strings.TrimPrefix(r.URL.Path, "/v1/native/retirement-operations/")
		if strings.HasSuffix(rest, "/physical-proof") {
			claimID := strings.TrimSuffix(rest, "/physical-proof")
			ch := r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
			st := o.byRetireStep[claimID]
			if !tier1Hash64(ch) || st == nil || st.deleteClaim.ID != claimID {
				w.WriteHeader(409)
				return
			}
			if o.blockedProofPermit != "" && st.deleteClaim.PermitID == o.blockedProofPermit {
				o.blockedProofReads++
				o.lastBlockedProof = activeBlockedProofRead{
					permit: st.deleteClaim.PermitID, claim: claimID,
					operation: st.deleteOpID, resource: st.retireIntent.ResourceID,
				}
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			now := time.Now().UTC()
			in := st.retireIntent
			delRec := nativeidentity.RetirementOperationRecord{
				PermitID: in.PermitID, IntentDigest: st.deleteClaim.IntentDigest, ClaimID: st.deleteClaim.ID,
				RequestDigest: st.deleteClaim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
				NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
				DatasetGUID: in.DatasetGUID, Step: admission.NativeRetireDelete, OperationID: st.deleteOpID, Outcome: "succeeded",
			}
			_ = json.NewEncoder(w).Encode(nativeretained.PhysicalProofDescriptor{
				Version: nativeretained.PhysicalProofVersion, Challenge: ch, IssuedAt: now,
				OwnerIncarnation: o.incarnation, OwnerScopeSHA256: o.scopeSHA256,
				Owner: o.descriptor, Original: o.originalPhysicalIdentity(st), Delete: delRec, StorageBackend: "zfs",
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
		}
		outcome := "accepted"
		if terminal {
			outcome = "succeeded"
		}
		in := st.retireIntent
		_ = json.NewEncoder(w).Encode(nativeidentity.RetirementOperationRecord{
			PermitID: in.PermitID, IntentDigest: claim.IntentDigest, ClaimID: claim.ID,
			RequestDigest: claim.RequestDigest, DomainID: in.DomainID, PolicyDigest: in.PolicyDigest,
			NativeName: in.NativeName, ResourceID: in.ResourceID, Dataset: in.Dataset,
			DatasetGUID: in.DatasetGUID, Step: claim.Step, OperationID: opID, Outcome: outcome,
		})
		return
	}
	w.WriteHeader(404)
}

func TestTier1ActiveProductionWriterEndToEndSharedCapTurnoverAndRecovery(t *testing.T) {
	exerciseTier1ActiveWriterTurnover(t, nil)
}

func TestTier1ActiveStockWarmIdleAndQueuedPriority(t *testing.T) {
	exerciseTier1Demand(t, nil, true)
}

func exerciseTier1ActiveWriterTurnover(t *testing.T, atRelease func(tier1ReleaseAuthorityFixture)) {
	t.Helper()
	exerciseTier1Demand(t, atRelease, false)
}

func exerciseTier1Demand(t *testing.T, atRelease func(tier1ReleaseAuthorityFixture), warm bool) {
	t.Helper()
	ctx := context.Background()
	pki := newActiveStackPKI(t)

	// Role-separated TLS 1.3 mTLS identities (no shared leaves).
	writer1TLS, writer1FP := pki.mint(t, "writer-gen1", false)
	writer2TLS, writer2FP := pki.mint(t, "writer-gen2", false)
	gwWriterTLS, gwWriterFP := pki.mint(t, "gateway-writer-client", true)
	allocWriterTLS, allocWriterFP := pki.mint(t, "allocator-writer-client", true)
	opWriterTLS, opWriterFP := pki.mint(t, "operator-writer-client", true)
	ownerClaimTLS, ownerClientFP := pki.mint(t, "owner-claim-client", true)
	ownerSrvTLS, ownerServerFP := pki.mint(t, "owner-server", false)
	writerOwnerCallTLS, _ := pki.mint(t, "writer-to-owner-client", true)
	stockATLS, fpA := pki.mint(t, "stock-provider-a", true)
	stockBTLS, fpB := pki.mint(t, "stock-provider-b", true)
	gwRPCServerTLS, _ := pki.mint(t, "gateway-rpc-server", false)

	// 1. Verify offline ledger migration is strictly refused without modifying state.
	offlineDir := t.TempDir()
	offlineDB := filepath.Join(offlineDir, "offline.db")
	offlineStore, err := admission.OpenSQLite(offlineDB, admission.Config{
		MaxObservationAge: time.Hour,
		Global:            admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2},
		Hosts:             map[string]admission.Host{"host-a": {Budget: admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools:             map[string]admission.Pool{tier1PoolA: {Budget: admission.Resources{CPU: 2000, RAM: 4096, Disk: 8192, Runners: 2}, Hosts: []string{"host-a"}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = offlineStore.Close()
	if err := admission.MigrateActiveTier1SQLite(ctx, offlineDB, filepath.Join(offlineDir, "missing.id")); !errors.Is(err, admission.ErrTier1ActiveMigration) {
		t.Fatalf("expected ErrTier1ActiveMigration for offline ledger, got %v", err)
	}

	// 2. Build fake managed GARM proxy (two fixed pools, one shared cap=1, no dynamic GARM writes).
	poolAJSON := map[string]any{
		"id": tier1PoolA, "provider_name": "stock", "image": "prebuilt", "flavor": "small",
		"max_runners": 2, "min_idle_runners": 0, "os_type": "linux", "os_arch": "amd64",
		"enabled": true, "repo_id": tier1RepoA, "repo_name": "private-repo-a", "generation": 1,
		"tags": []map[string]any{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a-isolated"}},
	}
	poolBJSON := map[string]any{
		"id": tier1PoolB, "provider_name": "stock", "image": "prebuilt", "flavor": "small",
		"max_runners": 2, "min_idle_runners": 0, "os_type": "linux", "os_arch": "amd64",
		"enabled": true, "repo_id": tier1RepoB, "repo_name": "private-repo-b", "generation": 1,
		"tags": []map[string]any{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-b-isolated"}},
	}
	var garmMu sync.Mutex
	jobAQueued := !warm
	jobBQueued := !warm
	idleA := false
	if warm {
		poolAJSON["min_idle_runners"] = 1
	}
	runnerACreated := false
	runnerBCreated := false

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
			case strings.HasPrefix(rest, tier1PoolA+"/runner-a/runner"):
				fmt.Fprint(w, `{"agentId":777,"agentName":"runner-a","gitHubUrl":"https://github.com/example/private-repo-a","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
				return
			case strings.HasPrefix(rest, tier1PoolB+"/runner-b/runner"):
				fmt.Fprint(w, `{"agentId":888,"agentName":"runner-b","gitHubUrl":"https://github.com/example/private-repo-b","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
				return
			case strings.HasSuffix(rest, "/credentials"):
				fmt.Fprint(w, `{"scheme":"OAuth","secret":"fixture"}`)
				return
			case strings.HasSuffix(rest, "/credentials_rsaparams"):
				fmt.Fprint(w, `{"D":"fixture"}`)
				return
			}
			w.WriteHeader(404)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			_ = json.NewEncoder(w).Encode([]any{poolAJSON, poolBJSON})
		case "/api/v1/pools/" + tier1PoolA:
			_ = json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + tier1PoolB:
			_ = json.NewEncoder(w).Encode(poolBJSON)
		case "/api/v1/jobs":
			jobs := []any{}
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
			_ = json.NewEncoder(w).Encode(jobs)
		case "/api/v1/instances":
			instances := []any{}
			if runnerACreated {
				status, runner := "creating", "pending"
				if idleA {
					status, runner = "running", "idle"
				}
				instances = append(instances, map[string]any{
					"id": "99999999-9999-4999-8999-111111111111", "name": "runner-a", "pool_id": tier1PoolA,
					"provider_name": "stock", "agent_id": 777, "status": status, "runner_status": runner,
				})
			}
			if runnerBCreated {
				instances = append(instances, map[string]any{
					"id": "99999999-9999-4999-8999-222222222222", "name": "runner-b", "pool_id": tier1PoolB,
					"provider_name": "stock", "agent_id": 888, "status": "creating", "runner_status": "pending",
				})
			}
			_ = json.NewEncoder(w).Encode(instances)
		default:
			w.WriteHeader(404)
		}
	}))
	sourceSPKI := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(sourceSPKI[:])

	// 3. Build boundary guarded native owner (zero SQLite store; real mTLS claim RPC).
	domain := strings.Repeat("d", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	poolSpec := nativeapi.Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("d", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: "bridge", ZFSDataset: "private", ProtectedImage: &img,
	}
	policy, err := nativeapi.NewPolicy(nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: tier1Controller, Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{tier1PoolA: poolSpec, tier1PoolB: poolSpec},
	})
	if err != nil {
		t.Fatal(err)
	}
	desc := nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf:     ownerClientFP,
		OwnerServerLeaf:     ownerServerFP,
		NativeServerKey:     strings.Repeat("4", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "incus-6.0.4",
		NativeServerVersion: "6.0.4",
	}
	owner := &activeRPCOwner{
		t:               t,
		incarnation:     strings.Repeat("7", 64),
		scopeSHA256:     strings.Repeat("8", 64),
		descriptor:      desc,
		replacementUUID: map[string]string{},
		replacementGen:  map[string]string{},
		execs:           map[string]*tier1ExecState{},
		byStep:          map[string]*tier1ExecState{},
		byRetireStep:    map[string]*tier1ExecState{},
	}
	owner.custody = newFixtureRetirementCustody(t, pki, owner.incarnation, owner.scopeSHA256)
	enrolledOwner := owner.custody.heads.enrollment
	ownerSrv := httptest.NewUnstartedServer(http.HandlerFunc(owner.serve))
	ownerSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
	ownerSrv.TLS = &tls.Config{
		Certificates: ownerSrvTLS.Certificates,
		ClientCAs:    pki.roots.Clone(),
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS13,
	}
	ownerSrv.StartTLS()
	t.Cleanup(ownerSrv.Close)

	// 4. Create v32 active ledger -> migrate to v33 -> activate explicitly.
	const fixtureObservationMaxAge = time.Hour
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "canonical-active.db")
	idPath := filepath.Join(dir, "canonical-active.id")

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 32768, Runners: 4}
	if err := admission.InitializeSQLite(dbPath, idPath, admission.Config{
		MaxObservationAge: fixtureObservationMaxAge, Global: budget,
		Hosts: map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			tier1PoolA: {Budget: budget, Hosts: []string{"host-a"}},
			tier1PoolB: {Budget: budget, Hosts: []string{"host-a"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(idPath)
	if err != nil {
		t.Fatal(err)
	}
	lineageID := strings.TrimSuffix(string(rawID), "\n")

	initStore, err := admission.OpenRuntimeSQLite(dbPath, idPath)
	if err != nil {
		t.Fatal(err)
	}
	fence, err := initStore.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	obsDesc, err := nativeidentity.Observe(ctx, nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: writerOwnerCallTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: ownerServerFP, OwnerClientLeaf: ownerClientFP,
	})
	if err != nil {
		t.Fatal(err)
	}
	hb, err := admission.ObservedNativeHostBinding("host-a", obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := initStore.BindHostIdentities(ctx, fence, []admission.HostBinding{hb}); err != nil {
		t.Fatal(err)
	}
	hostBinding, err := initStore.LookupHostBinding(ctx, "host-a")
	if err != nil {
		t.Fatal(err)
	}
	domainBinding, err := initStore.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
		Controller: tier1Controller, Host: "host-a", HostBindingSequence: hostBinding.Sequence,
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
	}, obsDesc)
	if err != nil {
		t.Fatal(err)
	}
	if err := initStore.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: []admission.HostObservation{{
		Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true,
	}}}); err != nil {
		t.Fatal(err)
	}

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
	if err := initStore.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	authA := admission.StockProviderAuthority{Controller: tier1Controller, PoolID: tier1PoolA, ProviderName: "stock", ClientFingerprint: fpA}
	authB := admission.StockProviderAuthority{Controller: tier1Controller, PoolID: tier1PoolB, ProviderName: "stock", ClientFingerprint: fpB}
	execImg := admission.ExecutionImage{
		Controller: tier1Controller, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("d", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	for _, item := range []struct {
		obs  stockidentity.Observation
		auth admission.StockProviderAuthority
	}{{obsPoolA, authA}, {obsPoolB, authB}} {
		if _, err := initStore.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
			SourceIdentity: item.obs.SourceIdentity(), SizeProfile: "small", Authority: item.auth, Execution: execImg,
		}, item.obs, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
			t.Fatal(err)
		}
	}
	if err := initStore.ReplaceBrokerPolicy(ctx, admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: tier1RepoA, Weight: 2, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: tier1PoolA, MaxRunners: 2}}},
			{ID: tier1RepoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: tier1PoolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: tier1Group, Name: "tier1-active-shared-cap-one",
			Hosts: []string{"host-a"}, Repositories: []string{tier1RepoA, tier1RepoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := initStore.Close(); err != nil {
		t.Fatal(err)
	}

	// Explicit transactional v32 -> v33 active migration.
	if err := admission.MigrateActiveTier1SQLite(ctx, dbPath, idPath); err != nil {
		t.Fatal(err)
	}
	// Unactivated v33 ledger must be refused by tier1writer.NewServer!
	if _, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: dbPath, IdentityFile: idPath, ServerTLS: writer1TLS}); err == nil {
		t.Fatal("expected unactivated v33 ledger to be refused by tier1writer.NewServer")
	}
	// Activate v33 ledger explicitly.
	if _, err := admission.ActivateTier1ActiveLedger(ctx, dbPath, idPath, admission.Tier1ActivationSpec{
		Version: admission.Tier1ActiveActivationVersion, LineageID: lineageID,
		WriterAuthorityID: writer1FP, ControllerID: tier1Controller,
		GatewayClientLeaf: gwWriterFP, AllocatorClientLeaf: allocWriterFP, OperatorClientLeaf: opWriterFP,
		Owners: []admission.Tier1OwnerIdentityPin{{
			Host: "host-a", DomainBindingSequence: domainBinding.Sequence,
			DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
			OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
		}},
		Scopes: []admission.Tier1ScopePin{
			{GroupID: tier1Group, RepositoryID: tier1RepoA, PoolID: tier1PoolA, Host: "host-a", Authority: authA},
			{GroupID: tier1Group, RepositoryID: tier1RepoB, PoolID: tier1PoolB, Host: "host-a", Authority: authB},
		},
		QualificationID: strings.Repeat("e", 64),
	}); err != nil {
		t.Fatal(err)
	}

	// Wrong writer authority leaf must be refused.
	if _, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{Database: dbPath, IdentityFile: idPath, ServerTLS: writer2TLS}); err == nil {
		t.Fatal("expected wrong writer server leaf to be refused")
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

	newHostConfig := func(store *admission.SQLiteStore) nativecontroller.Configuration {
		// This positive lifecycle fixture measures accepted-write recovery. Give
		// its loopback mTLS and SQLite terminal observations time under -race.
		return nativecontroller.Configuration{
			Store: store, Policy: policy, DomainBindingSequence: domainBinding.Sequence,
			PollInterval: 10 * time.Millisecond, TerminalTimeout: 10 * time.Second, RequireOwnerEpoch: true,
			RetirementCustody: owner.custody.reader, RetirementArmed: &owner.custody.pin,
			Owner: nativeidentity.Configuration{
				Endpoint: ownerSrv.URL, TLS: writerOwnerCallTLS,
				DomainID: policy.DomainID(), PolicyDigest: policy.Digest(),
				OwnerClientLeaf: ownerClientFP, OwnerServerLeaf: ownerServerFP,
				ExpectedOwnerEpoch: enrolledOwner.OwnerGeneration, ExpectedOwnerScope: enrolledOwner.Binding.Scope,
			},
		}
	}
	var pressureHeld atomic.Bool
	var pressureReads atomic.Int64
	startWriter := func(srvTLS *tls.Config) (*tier1writer.Server, *httptest.Server) {
		srv, err := tier1writer.NewServer(ctx, tier1writer.ServerConfig{
			Database: dbPath, IdentityFile: idPath, ServerTLS: srvTLS,
		})
		if err != nil {
			t.Fatal(err)
		}
		hostCfg := newHostConfig(srv.Store())
		ns, err := gateway.NewInstalledActiveGuardedNativeStock(ctx, srv.Store(), tier1Controller, map[string]gateway.NativeStockPool{
			tier1PoolA: {Metadata: metaA, Ownership: ownershipA, Hosts: map[string]nativecontroller.Configuration{"host-a": hostCfg}},
			tier1PoolB: {Metadata: metaB, Ownership: ownershipB, Hosts: map[string]nativecontroller.Configuration{"host-a": hostCfg}},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.AttachActiveNativeStock(ns); err != nil {
			t.Fatal(err)
		}
		if err := srv.AttachPlacementPressure(func(ctx context.Context, auth admission.StockProviderAuthority) *admission.Tier1PlacementPressure {
			pressureReads.Add(1)
			profiles, err := srv.Store().CurrentBrokerPoolProfiles(ctx)
			if err != nil {
				return nil
			}
			activation, current, err := srv.Store().LookupTier1Activation(ctx)
			if err != nil {
				return nil
			}
			now := time.Now().UTC()
			window, err := admission.CaptureTier1PressureWindow()
			if err != nil {
				return nil
			}
			return &admission.Tier1PlacementPressure{
				Lineage: activation.Spec.LineageID, Host: "host-a", Generation: current.Generation,
				DomainBinding: domainBinding.Sequence, PoolRevision: profiles[auth.PoolID].Sequence,
				Observed: now, Issued: now, Expires: now.Add(time.Second), Held: pressureHeld.Load(), Window: window,
			}
		}); err != nil {
			t.Fatal(err)
		}
		httpSrv := httptest.NewUnstartedServer(srv)
		httpSrv.Config.ErrorLog = log.New(io.Discard, "", 0)
		httpSrv.TLS = srv.TLSConfig()
		httpSrv.StartTLS()
		return srv, httpSrv
	}

	writerSrv, writerHTTP := startWriter(writer1TLS)
	defer func() {
		writerHTTP.Close()
		_ = writerSrv.Close()
	}()

	// Point boundary owner claim client at the active writer over mTLS 1.3.
	owner.writerURL = writerHTTP.URL
	owner.claimHTTP = &http.Client{Transport: &http.Transport{TLSClientConfig: ownerClaimTLS.Clone(), DisableKeepAlives: true}}

	newClients := func(endpoint, serverFP string) (*tier1writer.Client, *tier1writer.Client, *tier1writer.Client) {
		cfg := tier1writer.ClientConfig{Endpoint: endpoint, ServerLeafFingerprint: serverFP, ExpectedLineageID: lineageID}
		gwC, err := tier1writer.NewClient(cfg, gwWriterTLS)
		if err != nil {
			t.Fatal(err)
		}
		alC, err := tier1writer.NewClient(cfg, allocWriterTLS)
		if err != nil {
			t.Fatal(err)
		}
		opC, err := tier1writer.NewClient(cfg, opWriterTLS)
		if err != nil {
			t.Fatal(err)
		}
		return gwC, alC, opC
	}
	gwClient, allocClient, opClient := newClients(writerHTTP.URL, writer1FP)
	defer func() { gwClient.Close(); allocClient.Close(); opClient.Close() }()

	// Stateless gateway stock bridge mounted behind gatewayrpc.NewStandaloneActiveNativeStockHandler.
	bridge, err := tier1writer.NewGatewayStockBridge(gwClient, tier1Controller, []admission.StockProviderAuthority{authA, authB})
	if err != nil {
		t.Fatal(err)
	}
	startGateway := func(bridge *tier1writer.GatewayStockBridge) (*httptest.Server, *gatewayrpc.Client, *gatewayrpc.Client) {
		t.Helper()
		handler, err := gatewayrpc.NewStandaloneActiveNativeStockHandler(bridge, []gatewayrpc.StockScope{
			{Controller: tier1Controller, PoolID: tier1PoolA, ProviderName: "stock", ClientFingerprint: fpA},
			{Controller: tier1Controller, PoolID: tier1PoolB, ProviderName: "stock", ClientFingerprint: fpB},
		}, []string{writer1FP, gwWriterFP, allocWriterFP, opWriterFP})
		if err != nil {
			t.Fatal(err)
		}
		server := httptest.NewUnstartedServer(handler)
		server.Config.ErrorLog = log.New(io.Discard, "", 0)
		server.TLS = &tls.Config{
			Certificates: gwRPCServerTLS.Certificates, ClientCAs: pki.roots.Clone(),
			ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13,
		}
		server.StartTLS()
		t.Cleanup(server.Close)
		clientA, err := gatewayrpc.NewClient(server.URL, stockATLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(clientA.Close)
		clientB, err := gatewayrpc.NewClient(server.URL, stockBTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(clientB.Close)
		return server, clientA, clientB
	}
	gwRPCSrv, rpcClientA, rpcClientB := startGateway(bridge)
	if listB, err := rpcClientB.ListNativeStockProvider(ctx, tier1PoolB); err != nil || len(listB) != 0 {
		t.Fatalf("initial Pool B list failed: list=%+v err=%v", listB, err)
	}

	demandClient, err := garmapi.NewManagedDemand(stockSrv.URL, sourcePin, tier1Controller, stockTrust, []string{"stock"}, []string{tier1RepoA, tier1RepoB})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(demandClient.Close)
	// Every cycle fetches new stock demand, but the fixture reconciles its
	// host inventory once. Use that inventory's configured fixture deadline
	// so slow race runs still exercise the cap instead of the stale-input path.
	brokerOpts := capacitybroker.Options{MaxAge: fixtureObservationMaxAge, MaxAssignments: 100}

	beforeUnavailable, err := allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	owner.custody.heads.setUnavailable(true)
	unavailable, issueErr := brokerinput.ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demandClient, brokerOpts, time.Minute, "")
	owner.custody.heads.setUnavailable(false)
	if issueErr == nil || len(unavailable.Cycle.Grants) != 0 {
		t.Fatalf("missing independent custody must refuse fresh grants: %+v err=%v", unavailable.Cycle.Grants, issueErr)
	}
	afterUnavailable, err := allocClient.ReadPlanningState(ctx)
	if err != nil || beforeUnavailable.State.Sequence != afterUnavailable.State.Sequence {
		t.Fatalf("denied grant changed the audit sequence: %v", err)
	}

	// === STEP 1: Competing Repo A & Repo B jobs under shared cap=1 -> Repo A admitted, Repo B gets 0 grants ===
	cycle1, err := brokerinput.ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demandClient, brokerOpts, time.Minute, "")
	if err != nil {
		t.Fatalf("initial active grant cycle failed: %v", err)
	}
	if len(cycle1.Cycle.Grants) != 1 || cycle1.Cycle.Grants[0].Spec.Authority.PoolID != tier1PoolA {
		t.Fatalf("expected 1 grant for Pool A under shared cap=1, got %+v", cycle1.Cycle.Grants)
	}
	if warm {
		plan := cycle1.Cycle.Plan
		if len(plan.Assignments) != 1 || !plan.Assignments[0].Warm || plan.Assignments[0].JobID != "" {
			t.Fatalf("spare was not a job-free award: %+v", plan)
		}
		replay, err := brokerinput.ActiveGrantCycle(ctx, allocClient, demandClient, brokerOpts, time.Minute)
		if err != nil || len(replay.Grants) != 0 {
			t.Fatalf("outstanding spare charged twice: %+v %v", replay, err)
		}
	}
	// An empty batch fails input validation, even for an existing operation.
	// Use its real admitted spec and current sequence to exercise the replay fence.
	replayOp := tier1writer.DeterministicOperationID("active-grant-cycle", cycle1.Cycle.BatchID)
	beforeReplay, err := allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatalf("read state before altered payload replay: %v", err)
	}
	alterBatch := admission.BrokerGrantBatch{
		ID: cycle1.Cycle.BatchID, PolicyRevision: 1, ExpectedSequence: beforeReplay.State.Sequence,
	}
	if _, err := allocClient.IssueGrants(ctx, replayOp, beforeReplay.Generation, alterBatch); !errors.Is(err, tier1writer.ErrDenied) {
		t.Fatalf("expected ErrDenied for empty replay batch, got %v", err)
	}
	alterBatch.Grants = []admission.BrokerGrantSpec{cycle1.Cycle.Grants[0].Spec}
	if _, err := allocClient.IssueGrants(ctx, replayOp, beforeReplay.Generation, alterBatch); !errors.Is(err, tier1writer.ErrConflict) {
		t.Fatalf("expected ErrConflict on altered payload replay for same operation ID, got %v", err)
	}
	afterReplay, err := allocClient.ReadPlanningState(ctx)
	if err != nil || afterReplay.State.Sequence != beforeReplay.State.Sequence {
		t.Fatalf("altered replay changed the audit sequence: before=%d after=%d err=%v", beforeReplay.State.Sequence, afterReplay.State.Sequence, err)
	}

	// === STEP 2: Operator pause stops new grant issuance without stopping existing grant/job ===
	if _, err := opClient.SetGrantsPaused(ctx, tier1writer.DeterministicOperationID("pause", "1"), 1, true); err != nil {
		t.Fatalf("operator pause failed: %v", err)
	}
	stPaused, err := opClient.Status(ctx)
	if err != nil || stPaused.State != "grants_paused" || !stPaused.GrantsPaused {
		t.Fatalf("expected grants_paused status, got %+v (err=%v)", stPaused, err)
	}
	if _, err := opClient.SetGrantsPaused(ctx, tier1writer.DeterministicOperationID("resume", "1"), 1, false); err != nil {
		t.Fatalf("operator resume failed: %v", err)
	}

	// === STEP 3: Lost START ACK -> charge held + pending_outcome + handover refused -> writer restart -> read-only recovery ===
	garmMu.Lock()
	jobAQueued = false
	runnerACreated = true
	garmMu.Unlock()
	owner.mu.Lock()
	owner.dropNextStartACK = true
	owner.mu.Unlock()

	toolOS, toolArch, toolURL := string(common.Linux), string(common.Amd64), "https://stock.invalid/runner-linux-x64.tar.gz"
	bootA := common.BootstrapInstance{
		Name: "runner-a", PoolID: tier1PoolA, Flavor: "small", Image: "prebuilt",
		OSType: common.Linux, OSArch: common.Amd64, JitConfigEnabled: true,
		MetadataURL: "https://stock.invalid/api/v1/metadata", InstanceToken: "instance-secret",
		RepoURL: "https://github.com/example/private-repo-a", CallbackURL: "https://stock.invalid/api/v1/callbacks",
		Tools: []common.RunnerApplicationDownload{{OS: &toolOS, Architecture: &toolArch, DownloadURL: &toolURL}},
	}
	if _, err := gateway.StockCommandDigest(tier1Controller, authA.ProviderName, bootA); err != nil {
		t.Fatalf("invalid synthetic stock bootstrap: %v", err)
	}
	// Pressure latched AFTER issuance but BEFORE this otherwise eligible
	// grant could acquire a pending CREATE envelope or a reservation.
	pressureHeld.Store(true)
	beforeHold, err := allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	opID := admission.Tier1GatewayCreateOperationID(authA, bootA.Name)
	admitOp := tier1writer.DeterministicOperationID("stock-admit", "pending-grant-while-pressure-held")
	admitSpec := cycle1.Cycle.Grants[0].Spec
	admitSpec.Execution.Name = bootA.Name
	admitKey := sha256.Sum256([]byte(authA.Controller + "\x00" + authA.PoolID + "\x00" + bootA.Name))
	command, err := gateway.StockCommandDigest(tier1Controller, authA.ProviderName, bootA)
	if err != nil {
		t.Fatal(err)
	}
	admitPayload, err := json.Marshal(tier1writer.StockAdmitRequest{
		MutationHeader: tier1writer.MutationHeader{OperationID: admitOp, Generation: beforeHold.Generation},
		Placement: admission.PlacementRequest{Key: hex.EncodeToString(admitKey[:]), Pool: authA.PoolID,
			Resources: admitSpec.Resources, Execution: admitSpec.Execution, Hosts: []string{admitSpec.Host}, Strategy: "first_fit"},
		Authority: authA, CommandDigest: command,
	})
	if err != nil {
		t.Fatal(err)
	}
	admitRequest, err := http.NewRequestWithContext(ctx, http.MethodPost, writerHTTP.URL+tier1writer.RouteStockAdmit, bytes.NewReader(admitPayload))
	if err != nil {
		t.Fatal(err)
	}
	admitRequest.Header.Set("Content-Type", "application/json")
	admitTransport := &http.Transport{TLSClientConfig: gwWriterTLS.Clone(), DisableKeepAlives: true}
	defer admitTransport.CloseIdleConnections()
	admitResponse, err := (&http.Client{Transport: admitTransport}).Do(admitRequest)
	if err != nil {
		t.Fatal(err)
	}
	var pressureDenial struct {
		Code string `json:"code"`
	}
	decodeErr := json.NewDecoder(io.LimitReader(admitResponse.Body, 4096)).Decode(&pressureDenial)
	_ = admitResponse.Body.Close()
	if decodeErr != nil || admitResponse.StatusCode != http.StatusConflict || pressureDenial.Code != "host_pressure_held" ||
		writerSrv.Store().Tier1PressureOperationSeen(ctx, admitOp) {
		t.Fatalf("direct stock admission must refuse without journaling specifically for pressure: HTTP %d, %s, %v",
			admitResponse.StatusCode, pressureDenial.Code, decodeErr)
	}

	if _, err := rpcClientA.CreateNativeStockProvider(ctx, bootA); err == nil {
		t.Fatal("unused grant reached new CREATE during authenticated pressure hold")
	}
	afterHold, err := allocClient.ReadPlanningState(ctx)
	if err != nil || beforeHold.State.Sequence != afterHold.State.Sequence ||
		len(afterHold.State.Grants) != 1 || afterHold.State.Grants[0].State != "unused" ||
		afterHold.State.Grants[0].RequestKey != "" || writerSrv.Store().Tier1PressureOperationSeen(ctx, opID) {
		t.Fatalf("pressure refusal created pending state, changed accounting, or consumed the grant: %+v, %v", afterHold.State.Grants, err)
	}
	owner.mu.Lock()
	pressureHeldCreateCalls, pressureHeldStartCalls := owner.createCalls, owner.startCalls
	owner.mu.Unlock()
	if pressureHeldCreateCalls != 0 || pressureHeldStartCalls != 0 {
		t.Fatal("pressure hold reached original owner writes")
	}
	pressureHeld.Store(false)
	_, createErr := rpcClientA.CreateNativeStockProvider(ctx, bootA)
	if createErr == nil {
		t.Fatal("expected CREATE error on dropped START ACK")
	}
	owner.mu.Lock()
	createCalls, startCalls, dropStillArmed := owner.createCalls, owner.startCalls, owner.dropNextStartACK
	owner.mu.Unlock()
	if createCalls != 1 || startCalls != 1 || dropStillArmed {
		t.Fatalf("expected exactly one CREATE and START with the intentional ACK drop consumed: create=%d start=%d armed=%v err=%v", createCalls, startCalls, dropStillArmed, createErr)
	}
	stPending, err := opClient.Status(ctx)
	if err != nil || stPending.State != "pending_outcome" || stPending.HeldChargeCount != 1 || stPending.UnresolvedCreateCount != 1 {
		t.Fatalf("expected pending_outcome with held charge=1 and unresolved create=1, got %+v (err=%v)", stPending, err)
	}
	// Rotation/handover MUST refuse while an unresolved CREATE remains (never uses elapsed time).
	if _, err := opClient.PrepareHandover(ctx, tier1writer.DeterministicOperationID("ho-block", "1"), 1, strings.Repeat("6", 64), writer2FP); !errors.Is(err, tier1writer.ErrUnresolvedHandover) {
		t.Fatalf("expected ErrUnresolvedHandover while CREATE unresolved, got %v", err)
	}

	// Simulate writer authority interruption & clean restart on the same canonical v33 ledger (generation 1).
	gwRPCSrv.Close()
	writerHTTP.Close()
	_ = writerSrv.Close()
	writerSrv, writerHTTP = startWriter(writer1TLS)
	owner.mu.Lock()
	owner.writerURL = writerHTTP.URL
	owner.mu.Unlock()
	gwClient.Close()
	allocClient.Close()
	opClient.Close()
	gwClient, allocClient, opClient = newClients(writerHTTP.URL, writer1FP)
	bridge, err = tier1writer.NewGatewayStockBridge(gwClient, tier1Controller, []admission.StockProviderAuthority{authA, authB})
	if err != nil {
		t.Fatal(err)
	}

	// Reconnect through the installed stock RPC and recover the same CREATE.
	_, rpcClientA, rpcClientB = startGateway(bridge)
	alteredBoot := bootA
	alteredBoot.Image = "different-image"
	if _, err := rpcClientA.CreateNativeStockProvider(ctx, alteredBoot); err == nil {
		t.Fatal("an altered retry recovered the original handle")
	}
	pressureHeld.Store(true)
	replayReads := pressureReads.Load()
	createdA, err := rpcClientA.CreateNativeStockProvider(ctx, bootA)
	pressureHeld.Store(false)
	if pressureReads.Load() != replayReads {
		t.Fatal("existing exact CREATE recovery depended on pressure availability")
	}

	if err != nil || createdA.Status != common.InstanceRunning {
		t.Fatalf("installed CREATE retry did not recover the original running instance: %+v %v", createdA, err)
	}
	recoveredA, err := bridge.RecoverStockProviderCreate(ctx, bootA, authA)
	if err != nil {
		t.Fatalf("RecoverStockProviderCreate after authority restart failed: %v", err)
	}
	if owner.createCalls != 1 || owner.startCalls != 1 {
		t.Fatalf("read-only recovery repeated CREATE/START: create=%d start=%d", owner.createCalls, owner.startCalls)
	}
	handleA, err := stockhandle.Parse(recoveredA.Handle)
	if err != nil || handleA.String() != createdA.ProviderID {
		t.Fatalf("stock CREATE retry did not return the original committed handle: %v", err)
	}
	gotA, err := bridge.GetStockProvider(ctx, handleA.String(), authA)
	if err != nil || gotA.ProviderID != handleA.String() {
		t.Fatalf("GetStockProvider after recovery failed: got=%+v err=%v", gotA, err)
	}

	if warm {
		// A real stock runner can only supply compatible queued demand. GitHub
		// still chooses the job and its independent lifecycle is verified below.
		garmMu.Lock()
		idleA, jobAQueued, jobBQueued = true, true, true
		garmMu.Unlock()
		used, err := brokerinput.ActiveGrantCycle(ctx, allocClient, demandClient, brokerOpts, time.Minute)
		if err != nil || len(used.Grants) != 0 || len(used.Plan.CoveredByIdle) != 1 || used.Plan.CoveredByIdle[tier1RepoA+":1001"] != tier1PoolA || len(used.Plan.RemainingJobs) != 1 || used.Plan.RemainingJobs[0].ID != tier1RepoB+":2002" {
			t.Fatalf("warm match crossed repository or cap: %+v %v", used, err)
		}
		garmMu.Lock()
		idleA = false
		garmMu.Unlock()
	}

	// === STEP 4: Repo B denied strictly on shared cap=1 with read-only observation (zero second write) ===
	garmMu.Lock()
	jobAQueued = false
	runnerACreated = false
	garmMu.Unlock()
	stBeforeObserve, err := opClient.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	cycleBBlocked, err := brokerinput.ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demandClient, brokerOpts, time.Minute, recoveredA.Record.Handle.RequestKey)
	if err != nil {
		t.Fatalf("ActiveGrantCycleWithSharedCapEvidence failed: %v", err)
	}
	stAfterObserve, err := opClient.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if stAfterObserve.AuditSequence != stBeforeObserve.AuditSequence {
		t.Fatalf("read-only denial observer mutated audit sequence: before=%d after=%d", stBeforeObserve.AuditSequence, stAfterObserve.AuditSequence)
	}
	if len(cycleBBlocked.Cycle.Grants) != 0 || len(cycleBBlocked.SharedCapDenials) != 1 {
		t.Fatalf("expected 0 grants and 1 read-only denial for Repo B, got %+v", cycleBBlocked)
	}
	denial := cycleBBlocked.SharedCapDenials[0]
	if !denial.ReadOnly || !denial.OccupyingRunnerBound || denial.OccupyingRunner.RequestKey != recoveredA.Record.Handle.RequestKey || denial.GroupRunnerLimit != 1 || denial.ChargedGroupRunners != 1 {
		t.Fatalf("unexpected read-only shared cap denial evidence: %+v", denial)
	}

	// === STEP 5: Busy job refusal, owner-change refusal, and same-name replacement refusal ===
	var ghMu sync.Mutex
	jobAStatus := "in_progress"
	if recoveredA.Record.Physical.RecordedAt.IsZero() {
		t.Fatal("recovery did not preserve the original physical binding time")
	}
	startedAt := recoveredA.Record.Physical.RecordedAt.Add(time.Nanosecond).UTC()
	completedAt := startedAt.Add(time.Nanosecond)
	var ghURL string
	ghSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ghMu.Lock()
		defer ghMu.Unlock()
		if r.URL.Path == "/repos/example/private-repo-a/actions/jobs/1001" {
			var concl, end any
			if jobAStatus == "completed" {
				concl = "success"
				end = completedAt
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id": 1001, "run_id": 10, "run_attempt": 1, "runner_id": 777, "runner_name": "runner-a",
				"url": ghURL + r.URL.Path, "run_url": ghURL + "/repos/example/private-repo-a/actions/runs/10",
				"status": jobAStatus, "conclusion": concl, "started_at": startedAt, "completed_at": end,
			})
			return
		}
		w.WriteHeader(404)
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

	garmMu.Lock()
	runnerACreated = true
	garmMu.Unlock()
	jitSourceA, err := metaA.FetchProtected(ctx, tier1Controller, bootA, img, ownershipA)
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
	if err := writerSrv.Store().RecordNativeJob(ctx, recoveredA.Record.Physical.PermitID, inProgObs); err != nil {
		t.Fatal(err)
	}

	if _, reason, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedBusyJob {
		t.Fatalf("expected NativeStockBlockedBusyJob, got reason=%q err=%v", reason, err)
	}

	// Mark job completed + guest journal exited, then verify owner change and same-name replacement refusals.
	ghMu.Lock()
	jobAStatus = "completed"
	ghMu.Unlock()
	compObs, err := ghClient.ObserveJobLifecycle(ctx, repoADesc, 1001, jitSourceA.Observation())
	if err != nil {
		t.Fatal(err)
	}
	if err := writerSrv.Store().RecordNativeJob(ctx, recoveredA.Record.Physical.PermitID, compObs); err != nil {
		t.Fatal(err)
	}
	owner.mu.Lock()
	owner.execs[recoveredA.Record.Physical.PermitID].journalRecordedAt = completedAt.Add(time.Nanosecond)
	origEpoch := owner.incarnation
	owner.incarnation = strings.Repeat("5", 64)
	owner.mu.Unlock()
	if _, reason, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedOwnerFence {
		t.Fatalf("expected NativeStockBlockedOwnerFence on changed owner epoch, got reason=%q err=%v", reason, err)
	}

	// Same-name replacement on host MUST NOT be stopped or deleted.
	owner.mu.Lock()
	owner.incarnation = origEpoch
	owner.replacementUUID[recoveredA.Record.Physical.PermitID] = "dddddddd-dddd-4ddd-8ddd-dddddddddddd"
	owner.mu.Unlock()
	if _, err := rpcClientA.CreateNativeStockProvider(ctx, bootA); err == nil {
		t.Fatal("replayed CREATE accepted a same-name replacement")
	}
	if _, reason, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); err == nil || reason != gateway.NativeStockBlockedReplacement {
		t.Fatalf("expected NativeStockBlockedReplacement, got reason=%q err=%v", reason, err)
	}
	if owner.stopCalls != 0 || owner.deleteCalls != 0 {
		t.Fatalf("same-name replacement triggered STOP/DELETE: stop=%d delete=%d", owner.stopCalls, owner.deleteCalls)
	}

	// === STEP 6: Lost DELETE ACK leaves the exact claim durable. The
	// original charge cannot be released until ZFS absence is verified. ===
	permitA := recoveredA.Record.Physical.PermitID
	owner.mu.Lock()
	delete(owner.replacementUUID, permitA)
	owner.dropNextDeleteACK = true
	owner.blockedProofPermit = permitA
	owner.mu.Unlock()

	owner.custody.heads.setUnavailable(true)
	_, reason, holdErr := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA)
	owner.custody.heads.setUnavailable(false)
	if !errors.Is(holdErr, gateway.ErrUnavailable) || reason != gateway.NativeStockBlockedRetirementCustody {
		t.Fatalf("expected missing independent custody to block retirement: %s, %v", reason, holdErr)
	}
	owner.mu.Lock()
	beforeStop, beforeDelete := owner.stopCalls, owner.deleteCalls
	owner.mu.Unlock()
	if beforeStop != 0 || beforeDelete != 0 {
		t.Fatalf("unknown custody dispatched STOP or DELETE: %d/%d", beforeStop, beforeDelete)
	}

	assertBlockedWithoutRelease := func() {
		t.Helper()
		if _, found, err := writerSrv.Store().LookupGuardedOriginalStockRelease(ctx, authA, handleA); found || err != nil {
			t.Fatalf("unexpected release tombstone without physical proof: found=%v err=%v", found, err)
		}
	}
	startedDelete := time.Now()
	_, reason, lostErr := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA)
	elapsedDelete := time.Since(startedDelete)
	owner.mu.Lock()
	stops, deletes, ackDrops, proofBlocksBefore := owner.stopCalls, owner.deleteCalls, owner.deleteACKDrops, owner.blockedProofReads
	var ownerDeleteClaim, ownerDeleteOperation string
	if st := owner.execs[permitA]; st != nil {
		ownerDeleteClaim, ownerDeleteOperation = st.deleteClaim.ID, st.deleteOpID
	}
	owner.mu.Unlock()
	if !errors.Is(lostErr, gateway.ErrUnavailable) || reason != gateway.NativeStockBlockedPhysicalProof {
		t.Fatalf("expected the lost-ACK request to fail closed, got reason=%q err=%v elapsed=%s stop=%d delete=%d drops=%d first_proof_reads=%d", reason, lostErr, elapsedDelete, stops, deletes, ackDrops, proofBlocksBefore)
	}
	if stops != 1 || deletes != 1 || ackDrops != 1 || proofBlocksBefore > 1 || ownerDeleteClaim == "" || ownerDeleteOperation == "" {
		t.Fatalf("expected one STOP and DELETE with ACK genuinely dropped after the original claim: stop=%d delete=%d drops=%d first_proof_reads=%d", stops, deletes, ackDrops, proofBlocksBefore)
	}
	claim, err := writerSrv.Store().LookupNativeRetirementClaim(ctx, permitA, admission.NativeRetireDelete)
	if err != nil || claim.ID != ownerDeleteClaim || claim.PermitID != permitA {
		t.Fatalf("original DELETE claim not durable after the lost ACK: %v", err)
	}
	assertBlockedWithoutRelease()

	// A physical-proof blocked reason is also the fallback for unresolved
	// retirement history. Do not infer that the lost-ACK call reached proof.
	// Run one separate reconciliation with proof still withheld, and require
	// its exact proof GET to have reached the authenticated owner fixture.
	if _, reason, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA); !errors.Is(err, gateway.ErrUnavailable) || reason != gateway.NativeStockBlockedPhysicalProof {
		t.Fatalf("expected reconciliation to fail only while physical proof is withheld, got reason=%q err=%v", reason, err)
	}
	owner.mu.Lock()
	stops, deletes, ackDrops = owner.stopCalls, owner.deleteCalls, owner.deleteACKDrops
	proofReads, withheld := owner.blockedProofReads, owner.lastBlockedProof
	owner.mu.Unlock()
	expected := activeBlockedProofRead{permit: permitA, claim: claim.ID, operation: ownerDeleteOperation, resource: recoveredA.Record.Physical.ResourceID}
	if stops != 1 || deletes != 1 || ackDrops != 1 || proofReads != proofBlocksBefore+1 || withheld != expected {
		t.Fatalf("expected one new refusal for the exact original physical proof without repeating a mutation: stop=%d delete=%d drops=%d previous_reads=%d reads=%d exact=%v", stops, deletes, ackDrops, proofBlocksBefore, proofReads, withheld == expected)
	}
	accepted, err := writerSrv.Store().LookupNativeRetirementReceipt(ctx, claim.ID, "accepted")
	if err != nil || accepted.OwnerServerLeaf != ownerServerFP || accepted.Record.Outcome != "accepted" {
		t.Fatalf("lost ACK did not reconcile authenticated acceptance for the original DELETE: %v", err)
	}
	terminal, err := writerSrv.Store().LookupNativeRetirementReceipt(ctx, claim.ID, "succeeded")
	expectedTerminal := accepted.Record
	expectedTerminal.Outcome = "succeeded"
	if err != nil || terminal.OwnerServerLeaf != ownerServerFP || terminal.ObservedAt.Before(accepted.ObservedAt) || terminal.Record != expectedTerminal ||
		terminal.Record.PermitID != permitA || terminal.Record.ResourceID != expected.resource ||
		terminal.Record.ClaimID != claim.ID || terminal.Record.OperationID != ownerDeleteOperation {
		t.Fatalf("lost ACK did not reconcile matching authenticated terminal evidence for the original allocation: %v", err)
	}
	assertBlockedWithoutRelease()
	stAfterDrop, err := opClient.Status(ctx)
	if err != nil || stAfterDrop.HeldChargeCount != 1 || stAfterDrop.GroupCharged[tier1Group] != 1 {
		t.Fatalf("original reservation and group slot must remain charged without physical proof, got %+v (err=%v)", stAfterDrop, err)
	}
	stillBlocked, err := brokerinput.ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demandClient, brokerOpts, time.Minute, recoveredA.Record.Handle.RequestKey)
	if err != nil || len(stillBlocked.Cycle.Grants) != 0 || len(stillBlocked.SharedCapDenials) != 1 ||
		!stillBlocked.SharedCapDenials[0].OccupyingRunnerBound ||
		stillBlocked.SharedCapDenials[0].OccupyingRunner.RequestKey != recoveredA.Record.Handle.RequestKey {
		t.Fatalf("Repo B must remain blocked on A's exact charged slot until physical proof, got %+v (err=%v)", stillBlocked, err)
	}

	// The retry obtains physical proof and releases the exact reservation once.
	owner.mu.Lock()
	owner.blockedProofPermit = ""
	owner.mu.Unlock()
	if atRelease != nil {
		atRelease(tier1ReleaseAuthorityFixture{
			ctx: ctx, store: writerSrv.Store(), operator: opClient, host: newHostConfig(writerSrv.Store()),
			authority: authA, handle: handleA, database: dbPath, identity: idPath, nextAuthority: writer2FP,
		})
		return
	}
	receipt, _, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA)
	if err != nil || receipt.Outcome != gateway.DeletionReleased || receipt.Request.Key != recoveredA.Record.Handle.RequestKey {
		t.Fatalf("expected release of the original reservation after ZFS physical disappearance proof, got receipt=%+v err=%v", receipt, err)
	}

	// Duplicate Delete returns the same tombstone, without any new native mutation.
	dupReceipt, _, err := bridge.DeleteStockProviderWithReason(ctx, handleA.String(), authA)
	if err != nil || dupReceipt.Outcome != gateway.DeletionAlreadyReleased ||
		dupReceipt.Request != receipt.Request || !dupReceipt.ReleasedAt.Equal(receipt.ReleasedAt) {
		t.Fatalf("expected identical DeletionAlreadyReleased tombstone, got receipt=%+v err=%v", dupReceipt, err)
	}
	owner.mu.Lock()
	finalStops, finalDeletes, finalDrops := owner.stopCalls, owner.deleteCalls, owner.deleteACKDrops
	owner.mu.Unlock()
	if finalStops != 1 || finalDeletes != 1 || finalDrops != 1 {
		t.Fatalf("retry or duplicate must not repeat native STOP/DELETE: stop=%d delete=%d drops=%d", finalStops, finalDeletes, finalDrops)
	}
	if _, err := bridge.GetStockProvider(ctx, handleA.String(), authA); !errors.Is(err, gateway.ErrNotFound) {
		t.Fatalf("expected gateway.ErrNotFound after active release, got %v", err)
	}
	stReleased, err := opClient.Status(ctx)
	if err != nil || stReleased.HeldChargeCount != 0 || stReleased.GroupCharged[tier1Group] != 0 {
		t.Fatalf("expected 0 held charges and 0 group charged after release, got %+v (err=%v)", stReleased, err)
	}

	// Repo B is now admitted on the next active allocator cycle!
	cycleBAdmitted, err := brokerinput.ActiveGrantCycleWithSharedCapEvidence(ctx, allocClient, demandClient, brokerOpts, time.Minute, "")
	if err != nil {
		t.Fatalf("expected Repo B admission after A's authoritative release, got %v", err)
	}
	if len(cycleBAdmitted.Cycle.Grants) != 1 || cycleBAdmitted.Cycle.Grants[0].Spec.Authority.PoolID != tier1PoolB {
		t.Fatalf("expected 1 grant for Pool B after A release, got %+v", cycleBAdmitted.Cycle.Grants)
	}

	// === STEP 7: Generation handover 1 -> 2 permanently fences old writer gen=1 ===
	hoReq := strings.Repeat("9", 64)
	if _, err := opClient.PrepareHandover(ctx, tier1writer.DeterministicOperationID("ho-prep", "2"), 1, hoReq, writer2FP); err != nil {
		t.Fatalf("PrepareHandover failed after unresolved work cleared: %v", err)
	}
	if _, err := opClient.CommitHandover(ctx, tier1writer.DeterministicOperationID("ho-commit", "2"), 1, hoReq, 2, writer2FP); err != nil {
		t.Fatalf("CommitHandover failed: %v", err)
	}
	// Old gen=1 server and stale gen=1 client are now permanently refused!
	if _, err := opClient.Status(ctx); !errors.Is(err, tier1writer.ErrConflict) {
		t.Fatalf("expected old gen=1 writer to be refused after handover commit, got %v", err)
	}
	// New gen=2 writer opens canonical ledger cleanly at generation 2!
	writerHTTP.Close()
	_ = writerSrv.Close()
	writerSrv, writerHTTP = startWriter(writer2TLS)
	_, _, opClientGen2 := newClients(writerHTTP.URL, writer2FP)
	defer opClientGen2.Close()
	stGen2, err := opClientGen2.Status(ctx)
	if err != nil || stGen2.Generation != 2 || stGen2.AuthorityID != writer2FP || stGen2.State != "active" {
		t.Fatalf("expected gen=2 writer active after handover, got %+v (err=%v)", stGen2, err)
	}
}
