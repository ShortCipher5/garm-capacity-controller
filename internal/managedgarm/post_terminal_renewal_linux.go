//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const postTerminalReceiptName = "native-post-terminal-renewal.json"
const postTerminalPriorName = "native-post-terminal-prior-writer.json"

func stockRenewalDigest(v any) string {
	b, e := json.Marshal(v)
	if e != nil {
		return ""
	}
	return hashBytes(b)
}
func (p EnrolledControllerPlan) postTerminalPinned() bool { return p.PostTerminalRenewalSHA256 != "" }

// Read exactly the native ledger's signed immutable receipt, not an arbitrary
// new binding. The fence proof is validated by the native admission layer;
// this supervisor additionally verifies the original reviewer's signature,
// historical successor and live post-renewal signed writer proof.
func decodePostTerminalReceipt(raw []byte, pin string) (admission.DIRRenewalReceipt, error) {
	var r admission.DIRRenewalReceipt
	if !digest.MatchString(pin) || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), &r, admission.PostTerminalProofMaxBytes) != nil || r.Digest() != pin || !r.ValidPostTerminalTransition() {
		return r, ErrBoundary
	}
	canonical, e := json.Marshal(r)
	var compact bytes.Buffer
	if e != nil || json.Compact(&compact, raw) != nil || !bytes.Equal(canonical, compact.Bytes()) {
		return r, ErrBoundary
	}
	return r, nil
}
func postTerminalReceipt(f *bootstrapFiles, pin string) (admission.DIRRenewalReceipt, error) {
	var zero admission.DIRRenewalReceipt
	raw, _, e := providerFile(f.root, postTerminalReceiptName, admission.PostTerminalProofMaxBytes, f.uid, false)
	if e != nil {
		return zero, ErrBoundary
	}
	r, e := decodePostTerminalReceipt(raw, pin)
	if e != nil || !admission.VerifyPostTerminalRenewalPlatformRecords(r) {
		return zero, ErrBoundary
	}
	prior, _, e := providerFile(f.root, postTerminalPriorName, admission.PostTerminalProofMaxBytes, f.uid, false)
	if e != nil || !validPostTerminalPrior(prior, r.Plan) {
		return zero, ErrBoundary
	}
	return r, nil
}
func validPostTerminalPrior(raw []byte, p admission.DIRRenewalPlan) bool {
	var old admission.ProspectivePilotProof
	if p.PostTerminal == nil || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), &old, admission.PostTerminalProofMaxBytes) != nil || !old.ValidAuditSuffix() || old.Generation != 1 || old.GatewaySuccessorExclusionRelease == nil || old.GatewaySuccessorExclusionRelease.Outcome != "completed" {
		return false
	}
	b, e := json.Marshal(old)
	if e != nil || hashBytes(b) != p.PostTerminalPriorSHA256 {
		return false
	}
	next := *p.PostTerminal
	if !next.ValidAuditSuffix() || old.ObservedAt != next.ObservedAt || old.AuditSequence > next.AuditSequence || len(old.AuditSuffix) > len(next.AuditSuffix) {
		return false
	}
	for i, event := range old.AuditSuffix {
		if next.AuditSuffix[i] != event {
			return false
		}
	}
	next.AuditSuffix = old.AuditSuffix
	next.AuditSequence = old.AuditSequence
	return reflect.DeepEqual(old, next)
}

// Compare a historical paused binding against the original actual gen1 proof,
// then derive all effective gen2 pins from the exact reviewed native successor.
// No independent caller can supply new scope, pause, activation or file IDs.
func postTerminalEffectiveWriter(old PausedPilotWriterBinding, pair poolPair, lineage string, r admission.DIRRenewalReceipt) (PausedPilotWriterBinding, error) {
	var zero PausedPilotWriterBinding
	if !r.ValidPostTerminalTransition() || r.Plan.PostTerminal == nil || old.Generation != 1 || r.Plan.NextGeneration != 2 {
		return zero, ErrBoundary
	}
	prior := r.Plan.PostTerminal
	a, n := r.Plan.Original.Spec, r.Plan.Next
	if _, e := old.validate(pair, lineage); e != nil || prior.LineageID != lineage ||
		prior.AuthorityID != old.AuthorityID || prior.Generation != old.Generation || prior.ControllerID != a.ControllerID ||
		prior.QualificationID != old.QualificationID || prior.ActivationSHA256 != old.ActivationSHA256 ||
		r.Plan.Original.PayloadHash != old.ActivationSHA256 ||
		prior.PauseOperationSHA256 != old.PauseOperationSHA256 || prior.PauseOperationSequence != old.PauseOperationSequence ||
		prior.LedgerDevice != old.LedgerDevice || prior.LedgerInode != old.LedgerInode ||
		prior.IdentityDevice != old.IdentityDevice || prior.IdentityInode != old.IdentityInode ||
		old.WriterServerLeafSHA256 != a.WriterAuthorityID || prior.GatewayClientLeafSHA256 != old.GatewayClientLeafSHA256 ||
		prior.AllocatorClientLeafSHA256 != old.AllocatorClientLeafSHA256 || a.GatewayClientLeaf != old.GatewayClientLeafSHA256 ||
		a.AllocatorClientLeaf != old.AllocatorClientLeafSHA256 || a.WriterAuthorityID != old.AuthorityID ||
		n.LineageID != lineage || n.ControllerID != a.ControllerID || n.QualificationID != old.QualificationID ||
		len(prior.BirthScopes) != 2 || len(a.BirthScopes) != 2 || len(n.BirthScopes) != 2 {
		return zero, ErrBoundary
	}
	next := old
	next.AuthorityID, next.WriterServerLeafSHA256 = n.WriterAuthorityID, n.WriterAuthorityID
	next.GatewayClientLeafSHA256, next.AllocatorClientLeafSHA256 = n.GatewayClientLeaf, n.AllocatorClientLeaf
	next.Generation = r.Plan.NextGeneration
	raw, e := json.Marshal(n)
	if e != nil {
		return zero, ErrBoundary
	}
	next.ActivationSHA256 = hashBytes(append([]byte("tier1-active-activation/v1\x00"+lineage+"\x00"), raw...))
	for i, id := range pair.IDs {
		before, bok := a.CommissionedBirthScope(id)
		after, aok := n.CommissionedBirthScope(id)
		if !bok || !aok || before.Scope.Host != old.Hosts[i] || before.Scope.RepositoryID != old.Repositories[i] ||
			before.Scope.RepositoryNumericID != old.RepositoryNumericIDs[i] || before.Scope.GroupID != old.GroupID ||
			before.Authority.ProviderName != old.ProviderNames[i] || before.Authority.ClientFingerprint != old.ProviderClientLeaves[i] ||
			before.ReceiptSHA256 != old.BirthReceiptSHA256[i] ||
			after.Scope.PoolID != id || after.Scope.Host != before.Scope.Host ||
			after.Scope.RepositoryID != before.Scope.RepositoryID || after.Scope.RepositoryNumericID != before.Scope.RepositoryNumericID ||
			after.Scope.GroupID != before.Scope.GroupID || after.Authority.ProviderName != before.Authority.ProviderName {
			return zero, ErrBoundary
		}
		seen := false
		for _, b := range prior.BirthScopes {
			if b.PoolID == id {
				if seen || b.Host != old.Hosts[i] || b.GroupID != old.GroupID || b.RepositoryID != old.Repositories[i] ||
					b.RepositoryNumericID != old.RepositoryNumericIDs[i] || b.ProviderName != old.ProviderNames[i] ||
					b.ProviderClientLeaf != old.ProviderClientLeaves[i] || b.BirthReceiptSHA256 != old.BirthReceiptSHA256[i] {
					return zero, ErrBoundary
				}
				seen = true
			}
		}
		if !seen {
			return zero, ErrBoundary
		}
		next.ProviderClientLeaves[i], next.BirthReceiptSHA256[i] = after.Authority.ClientFingerprint, after.ReceiptSHA256
	}
	if _, e := next.validate(pair, lineage); e != nil {
		return zero, ErrBoundary
	}
	return next, nil
}

// Every historical stock leaf remains exact; the observed authority generation
// changes only in native writer custody. Other role certificates cannot be
// silently substituted for these valid, sealed stock leaves.
func verifyPostTerminalStock(f *bootstrapFiles, p EnrolledControllerPlan, at time.Time) (PausedPilotWriterBinding, error) {
	var zero PausedPilotWriterBinding
	receipt, e := postTerminalReceipt(f, p.PostTerminalRenewalSHA256)
	if e != nil || p.PausedWriter == nil || p.GatewaySuccessorRestartFromSHA256 == "" || receipt.Applied.After(at) {
		return zero, ErrBoundary
	}
	terminal, e := p.readSuccessor(f)
	old := receipt.Plan.PostTerminal
	if e != nil || terminal.Generation.PassthroughGeneration != p.GatewaySuccessorRestartFromSHA256 || old == nil || old.GatewaySuccessorExclusion == nil || old.GatewaySuccessorExclusionRelease == nil || old.GatewaySuccessorExclusionRelease.ReceiptSHA256 != terminal.digest() || old.GatewaySuccessorExclusionRelease.PlanSHA256 != terminal.Plan.digest() {
		return zero, ErrBoundary
	}
	var review gatewaySuccessorReview
	raw, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
	if e != nil || hashBytes(raw) != terminal.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil || !reflect.DeepEqual(review.Exclusion, old.GatewaySuccessorExclusion) {
		return zero, ErrBoundary
	}
	initial, _, e := commissionedControllerEvidence(f, p.Original.Enrollment.Boundary)
	var hist initialProviderJournal
	if e != nil || initial.ReviewerSPKISHA256 != old.GatewaySuccessorExclusion.ReviewKeySHA256 || f.read("initial-provider-transition-intent.json", &hist) != nil || hist.Stage == nil || hist.Evidence == nil || hist.Evidence.ReviewSHA256 != initial.ReviewSHA256 || hist.Evidence.ReviewSHA256 != terminal.Observation.Original.Initial || validateSealedConfigSet(hist.Stage.Sealed, hist.Stage.Names) != nil {
		return zero, ErrBoundary
	}
	if held := receipt.Plan.PostTerminalHeldGateway; held != nil {
		raw, _, e := providerFile(f.root, "initial-provider-transition-intent.json", 1<<20, f.uid, false)
		if e != nil || hashBytes(raw) != held.SealedStockReceiptSHA256 {
			return zero, ErrBoundary
		}
	}
	seals, e := measureStockConfiguration(hist.Spec)
	if e != nil || !reflect.DeepEqual(seals, hist.Stage.Sealed) || stockRenewalDigest(seals) != receipt.Plan.PostTerminalManagedEvidenceSHA256 {
		return zero, ErrBoundary
	}
	next, e := postTerminalEffectiveWriter(*p.PausedWriter, terminal.Observation.Original.Pair, p.LineageID, receipt)
	if e != nil {
		return zero, ErrBoundary
	}
	for i, name := range next.ProviderNames {
		if next.ProviderClientLeaves[i] != hist.Stage.RoleLeafPins[name+"-stock"] {
			return zero, ErrBoundary
		}
	}
	return next, nil
}
func postTerminalObservationPinned(o enrolledObservation) bool {
	return o.PostTerminalRenewalSHA256 != "" || o.EffectivePausedWriterSHA256 != "" || o.EffectivePausedWriterBinding != ""
}
func samePostTerminalObservation(a, b enrolledObservation) bool {
	return a.PostTerminalRenewalSHA256 == b.PostTerminalRenewalSHA256 && a.EffectivePausedWriterSHA256 == b.EffectivePausedWriterSHA256 && a.EffectivePausedWriterBinding == b.EffectivePausedWriterBinding
}
func postTerminalHistoryCompatible(a, b enrolledObservation) bool {
	if !postTerminalObservationPinned(a) {
		return true
	}
	return samePostTerminalObservation(a, b)
}
func postTerminalWriterValid(w admission.PilotWriterObservation, o enrolledObservation) bool {
	if w.Prospective == nil || w.Prospective.PostTerminalRenewal == nil || !digest.MatchString(o.PostTerminalRenewalSHA256) || !digest.MatchString(o.EffectivePausedWriterSHA256) {
		return false
	}
	p := w.Prospective
	r := p.PostTerminalRenewal
	if r.Digest() != o.PostTerminalRenewalSHA256 || !r.ValidPostTerminalTransition() || !p.ValidAuditSuffix() || r.Plan.PostTerminal.GatewaySuccessorExclusionRelease.ReceiptSHA256 != o.GatewaySuccessorSHA256 {
		return false
	}
	start, e := time.Parse(time.RFC3339Nano, o.RestartFirstStartedAt)
	if e != nil || !r.Applied.Before(start) {
		return false
	}
	var old PausedPilotWriterBinding
	if gatewayrpc.Decode(bytes.NewReader([]byte(o.PausedWriterBinding)), &old) != nil {
		return false
	}
	oldPin, e := old.validate(o.Pair, o.LineageID)
	if e != nil || oldPin != o.PausedWriterSHA256 {
		return false
	}
	next, e := postTerminalEffectiveWriter(old, o.Pair, o.LineageID, *r)
	if e != nil {
		return false
	}
	pin, e := next.validate(o.Pair, o.LineageID)
	raw, je := json.Marshal(next)
	return e == nil && je == nil && pin == o.EffectivePausedWriterSHA256 && string(raw) == o.EffectivePausedWriterBinding
}

// InspectPostTerminalManagedEvidence prepares no new state. It measures the
// exact original sealed set while the original/candidate/stock/ingress
// identities are present and stopped, with no enable effect journal.
func InspectPostTerminalManagedEvidence(ctx context.Context, p EnrolledControllerPlan) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || p.Enable || p.WriterOnlyRoutes || p.postTerminalPinned() || p.PausedWriter == nil || p.GatewaySuccessorRestartFromSHA256 == "" || p.TransitionSHA256 != "" || !p.Original.Enrollment.valid() {
		return nil, ErrBoundary
	}
	f, e := openBootstrapFiles(p.Original.Enrollment.Boundary.AdminSecretDirectory, 0)
	if e != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	lock, e := lockProviderTransition(f)
	if e != nil {
		return nil, ErrBoundary
	}
	defer lock.Close()
	if !noEnableEffects(f) || !onlyExpectedAttempts(f, p.Original.Enrollment) {
		return nil, ErrBoundary
	}
	r, e := p.readSuccessor(f)
	if e != nil || p.GatewaySuccessorRestartFromSHA256 != r.Generation.PassthroughGeneration {
		return nil, ErrBoundary
	}
	journal, _, e := gatewaySuccessorHistorical(f, r.Plan)
	if e != nil || journal.Stage == nil || journal.Evidence == nil {
		return nil, ErrBoundary
	}
	d, e := openRestartDocker(r.Plan.Candidate.DockerSocket)
	if e != nil {
		return nil, ErrBoundary
	}
	defer d.transport.CloseIdleConnections()
	// This read-only inspector deliberately never starts an absent daemon.
	// Before separately authorized daemon-only start, independently inspect
	// retained on-disk stop/restart-policy/shim state. Then require zero running
	// rows and exactly the four expected stopped definitions on this socket.
	var rows []struct{ ID string }
	if initialReadDockerJSON(ctx, d, "/containers/json", &rows) != nil || len(rows) != 0 {
		return nil, ErrBoundary
	}
	var originalReview gatewaySuccessorReview
	raw, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
	if e != nil || hashBytes(raw) != r.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &originalReview) != nil || originalReview.Exclusion == nil {
		return nil, ErrBoundary
	}
	var recovered gatewaySuccessorRecoveryReview
	if r.RecoverySHA256 != "" {
		raw, _, e = providerFile(f.root, successorRecoveryPrefix+"review.json", 1<<20, f.uid, false)
		if e != nil || hashBytes(raw) != r.RecoverySHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &recovered) != nil {
			return nil, ErrBoundary
		}
	}
	ids := []string{r.Plan.Candidate.GarmID, r.Plan.Candidate.ControllerID, r.Plan.Candidate.IngressID, r.Plan.Original.Original.Enrollment.Boundary.ControllerID}
	exactInventory := func() bool {
		var all []struct{ ID string }
		if initialReadDockerJSON(ctx, d, "/containers/json?all=1", &all) != nil || len(all) != len(ids) {
			return false
		}
		found := map[string]bool{}
		for _, row := range all {
			if found[row.ID] {
				return false
			}
			found[row.ID] = true
		}
		for _, id := range ids {
			if !found[id] {
				return false
			}
		}
		return true
	}
	if !exactInventory() {
		return nil, ErrBoundary
	}
	images := []string{r.Plan.Candidate.GarmImage, r.Plan.Candidate.ControllerImage, r.Plan.Candidate.IngressImage, r.Plan.Original.Original.Enrollment.Boundary.ControllerImage}
	pins := []string{journal.Evidence.Definitions[0], r.Observation.CandidateDefinitionSHA256, journal.Evidence.Definitions[2], r.Observation.OriginalDefinitionSHA256}
	for i, id := range ids {
		c, e := d.inspect(ctx, id)
		var state restartLifecycleState
		var def successorFullDefinition
		path := "/containers/" + id + "/json"
		if e != nil || c.State.Running || c.State.Pid != 0 || c.State.Paused || c.State.Restarting || c.State.Dead || c.State.Status != "exited" || !matchesEnrolledDefinition(c, pins[i]) || initialReadDockerJSON(ctx, d, path, &state) != nil || initialReadDockerJSON(ctx, d, path, &def) != nil {
			return nil, ErrBoundary
		}
		if !validPostTerminalStoppedContainer(state, def, id, images[i], time.Now().UTC()) {
			return nil, ErrBoundary
		}
		if i == 3 {
			started, se := time.Parse(time.RFC3339Nano, state.State.StartedAt)
			stopped, ste := time.Parse(time.RFC3339Nano, state.State.FinishedAt)
			if se != nil || ste != nil || !started.Before(originalReview.IssuedAt) || stopped.Before(originalReview.IssuedAt) || !stopped.Before(originalReview.ExpiresAt) || r.RecoverySHA256 != "" && !stopped.Equal(recovered.Observation.OldFinishedAt) {
				return nil, ErrBoundary
			}
		}
	}
	if initialReadDockerJSON(ctx, d, "/containers/json", &rows) != nil || len(rows) != 0 || !exactInventory() {
		return nil, ErrBoundary
	}

	seals, e := measureStockConfiguration(journal.Spec)
	if e != nil || !reflect.DeepEqual(seals, journal.Stage.Sealed) || validateSealedConfigSet(seals, journal.Stage.Names) != nil {
		return nil, ErrBoundary
	}
	return json.Marshal(map[string]any{"gateway_successor_sha256": r.digest(), "managed_evidence_sha256": stockRenewalDigest(seals), "original_sealed_files": seals})
}

func validPostTerminalStoppedContainer(c restartLifecycleState, def successorFullDefinition, id, image string, now time.Time) bool {
	if c.ID != id || c.Image != image || c.RestartCount == nil || *c.RestartCount != 0 || c.State.Status != "exited" || c.State.Running || c.State.Pid != 0 || c.State.Paused || c.State.Restarting || c.State.Dead || c.State.Error == nil || *c.State.Error != "" {
		return false
	}
	var policy struct {
		Name              string
		MaximumRetryCount int
	}
	var auto bool
	if json.Unmarshal(def.HostConfig["RestartPolicy"], &policy) != nil || (policy.Name != "no" && policy.Name != "") || policy.MaximumRetryCount != 0 || json.Unmarshal(def.HostConfig["AutoRemove"], &auto) != nil || auto {
		return false
	}
	start, e := time.Parse(time.RFC3339Nano, c.State.StartedAt)
	finish, fe := time.Parse(time.RFC3339Nano, c.State.FinishedAt)
	return e == nil && fe == nil && !start.IsZero() && !finish.Before(start) && !finish.After(now)
}

// Only a held-gateway renewal has a first, specifically reviewed generation-2
// native recipe. Authorize that exact file and its mounted public credentials,
// not an arbitrary config that happens to satisfy the generic writer-only
// schema. The exact native receipt/platform seal is verified first.
func verifyReviewedHeldGatewayInstallation(f *bootstrapFiles, p EnrolledControllerPlan, root *os.Root, raw []byte) error {
	if !p.postTerminalPinned() {
		return nil
	}
	receipt, e := postTerminalReceipt(f, p.PostTerminalRenewalSHA256)
	if e != nil {
		return ErrBoundary
	}
	review := receipt.Plan.PostTerminalHeldGateway
	if review == nil {
		return nil
	}
	return matchReviewedHeldGatewayInstallation(receipt.Plan, root, raw, 65532)
}

func matchReviewedHeldGatewayInstallation(plan admission.DIRRenewalPlan, root *os.Root, raw []byte, owner uint32) error {
	r := plan.PostTerminalHeldGateway
	if r == nil || root == nil || r.ConfigDirectoryUID != owner || hashBytes(raw) != r.SuccessorConfigSHA256 || root.Name() != r.ConfigDirectory {
		return ErrBoundary
	}
	info, e := root.Stat(".")
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return ErrBoundary
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint64(stat.Dev) != r.ConfigDirectoryDevice || stat.Ino != r.ConfigDirectoryInode || stat.Uid != r.ConfigDirectoryUID || stat.Gid != r.ConfigDirectoryGID {
		return ErrBoundary
	}
	for _, ref := range r.TLSReferences {
		name, ok := strings.CutPrefix(ref.ConfigPath, "/run/controlplane/config/")
		if !ok || name == "" || !filepath.IsLocal(name) || filepath.Clean(name) != name {
			return ErrBoundary
		}
		raw, _, e := providerFile(root, name, 64<<10, owner, false)
		if e != nil {
			return ErrBoundary
		}
		block, rem := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rem)) != 0 {
			return ErrBoundary
		}
		cert, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return ErrBoundary
		}
		pin := ""
		for _, role := range plan.Pins {
			if role.Role == ref.Role {
				if ref.Kind == "leaf" {
					pin = role.Installed
				} else if ref.Kind == "issuer" {
					pin = role.InstalledCA
				}
			}
		}
		if pin == "" || hashBytes(cert.Raw) != pin {
			return ErrBoundary
		}
	}
	return nil
}
