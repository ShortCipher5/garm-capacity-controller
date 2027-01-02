//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

// Pre-enable, same-boot restart of all three retained containers. A process
// generation is not an identity alias: the new generation must be fresh, and
// the stock controller, network and all three retained definitions are still
// verified independently by the enrolled measurement and successor checks.
// Host reboots and partially restarted/shared namespaces are out of scope.
func freshGatewaySuccessorRestart(old, next initialControllerURLGeneration) bool {
	return freshGatewaySuccessorRestartMode(old, next, false)
}

// Only live post-terminal verification can opt in to recycled nsfs identity.
// The generic structural predicate above retains its stricter historical rule.
func freshGatewaySuccessorRestartMode(old, next initialControllerURLGeneration, recycled bool) bool {
	if old.StockID != next.StockID || old.ControllerUUID != next.ControllerUUID ||
		old.NetworkID != next.NetworkID || old.BootID != next.BootID ||
		!digest.MatchString(old.StockID) || !stockUUID(old.ControllerUUID) ||
		!digest.MatchString(old.NetworkID) || !stockUUID(old.BootID) ||
		!digest.MatchString(old.PassthroughGeneration) || !digest.MatchString(next.PassthroughGeneration) ||
		old.PassthroughGeneration == next.PassthroughGeneration ||
		old.Namespace == "" || next.Namespace == "" || old.NamespaceInode == 0 || next.NamespaceInode == 0 ||
		(!recycled && (old.Namespace == next.Namespace || old.NamespaceDev == next.NamespaceDev && old.NamespaceInode == next.NamespaceInode)) {
		return false
	}
	seen := map[int]bool{}
	for i, pid := range next.PIDs {
		if pid <= 1 || seen[pid] || old.PIDs[i] <= 1 || old.Starts[i] == 0 || next.Starts[i] <= old.Starts[i] {
			return false
		}
		seen[pid] = true
	}
	return true
}

// This helper is called only for a live post-terminal observation. Pure
// historical receipt comparisons remain strict unless actual old-process
// absence has been established on the present same-boot host.
func freshPostTerminalRestart(old, next initialControllerURLGeneration, readStart func(int) (uint64, error)) bool {
	return freshPostTerminalStructuralRestart(old, next) && historicalPeerGenerationsAbsent(old, readStart)
}

func freshPostTerminalStructuralRestart(old, next initialControllerURLGeneration) bool {
	latest := max(old.Starts[0], old.Starts[1], old.Starts[2])
	return freshGatewaySuccessorRestartMode(old, next, true) && next.Starts[0] > latest && next.Starts[1] > latest && next.Starts[2] > latest
}

func freshRestartForObservation(old initialControllerURLGeneration, o enrolledObservation) bool {
	if digest.MatchString(o.PostTerminalRenewalSHA256) {
		return freshPostTerminalStructuralRestart(old, o.Generation)
	}
	return freshGatewaySuccessorRestart(old, o.Generation)
}

// The structural comparison can be used for immutable history. The live
// caller additionally proves old process epochs absent before accepting it.
func postTerminalHistoricalPeersAbsent(old initialControllerURLGeneration, o enrolledObservation) bool {
	return !digest.MatchString(o.PostTerminalRenewalSHA256) || historicalPeerGenerationsAbsent(old, processStartTime)
}

// The historical receipt and writer binding stay unchanged. A new plan must
// explicitly pin the terminal generation it supersedes. The ordinary path
// still requires the exact same measured generation.
func successorObservationMatches(p EnrolledControllerPlan, r gatewaySuccessorReceipt, o enrolledObservation) bool {
	if o.GatewaySuccessorSHA256 != r.digest() || p.GatewaySuccessorSHA256 != o.GatewaySuccessorSHA256 ||
		o.GatewaySuccessorRestartFromSHA256 != p.GatewaySuccessorRestartFromSHA256 ||
		o.Pair != r.Observation.Original.Pair || o.JournalIdentity != r.Observation.Original.JournalIdentity ||
		o.Initial != r.Observation.Original.Initial || o.PausedWriterSHA256 != r.Observation.Original.PausedWriterSHA256 ||
		o.PausedWriterBinding != r.Observation.Original.PausedWriterBinding || o.PostTerminalRenewalSHA256 != p.PostTerminalRenewalSHA256 {
		return false
	}
	if p.GatewaySuccessorRestartFromSHA256 == "" {
		return !postTerminalObservationPinned(o) && o.Generation == r.Generation && o.RestartFirstStartedAt == "" && o.RestartLastStartedAt == ""
	}
	return p.PausedWriter != nil && p.GatewaySuccessorRestartFromSHA256 == r.Generation.PassthroughGeneration &&
		freshRestartForObservation(r.Generation, o)
}

func successorDefinitionMatches(row container, pin string, restarted bool) bool {
	if restarted {
		return matchesEnrolledDefinition(row, pin)
	}
	return initialDefinitionHash(row) == pin
}

// Only Docker's literal null/empty-array representation can vary for these
// three known fields. The original full signed hash remains the required
// result. Do not normalize missing, nonempty, or different values.
func checkedRestartSharedGatewayDefinitions(old, next, stock successorFullDefinition, stockID string, candidate container, committed string) (string, error) {
	return checkedRestartSharedGatewayDefinitionState(old, next, stock, stockID, candidate, committed, false)
}

func checkedRestartSharedGatewayDefinitionState(old, next, stock successorFullDefinition, stockID string, candidate container, committed string, allowStopped bool) (string, error) {

	if (!candidate.State.Running && !allowStopped) || !digest.MatchString(committed) {
		return "", ErrBoundary
	}
	clone := func(in map[string]json.RawMessage) map[string]json.RawMessage {
		out := make(map[string]json.RawMessage, len(in))
		for k, v := range in {
			out[k] = v
		}
		return out
	}
	empty := func(v json.RawMessage) bool { return bytes.Equal(v, []byte("null")) || bytes.Equal(v, []byte("[]")) }
	fields := []string{"Dns", "DnsSearch", "DnsOptions"}
	// 0=unchanged, 1=null, 2=[] independently per field. Both sides must
	// actually carry a zero-length value before projecting that field.
	for variant := 0; variant < 27; variant++ {
		a, b := old, next
		a.HostConfig, b.HostConfig = clone(old.HostConfig), clone(next.HostConfig)
		valid, n := true, variant
		for _, field := range fields {
			choice := n % 3
			n /= 3
			if choice == 0 {
				continue
			}
			if !empty(a.HostConfig[field]) || !empty(b.HostConfig[field]) {
				valid = false
				break
			}
			value := json.RawMessage("null")
			if choice == 2 {
				value = json.RawMessage("[]")
			}
			a.HostConfig[field], b.HostConfig[field] = value, value
		}
		if valid {
			if h, e := checkedSharedGatewayDefinitionState(a, b, stock, stockID, candidate, allowStopped, committed); e == nil && h == committed {
				return h, nil
			}
		}
	}
	return "", ErrBoundary
}

type restartLifecycleState struct {
	ID, Image    string
	RestartCount *int
	State        struct {
		Status                            string
		Running, Paused, Restarting, Dead bool
		Pid                               int
		Error                             *string
		StartedAt, FinishedAt             string
	}
}

// Native inspection binds fresh process start wall-clock intervals to the
// later writer/route observation and keeps the old gateway stopped at the
// original approved effect window (exact stop timestamp for recovery).
func restartLifecycleTimes(r gatewaySuccessorReceipt, review gatewaySuccessorReview, recoveryStop time.Time, old restartLifecycleState, peers [3]restartLifecycleState, generation initialControllerURLGeneration, now time.Time) (string, string, error) {
	invalid := func() (string, string, error) { return "", "", ErrBoundary }
	original, candidate := r.Plan.Original.Original.Enrollment.Boundary, r.Plan.Candidate
	startOld, startErr := time.Parse(time.RFC3339Nano, old.State.StartedAt)
	stopOld, stopErr := time.Parse(time.RFC3339Nano, old.State.FinishedAt)
	if old.ID != original.ControllerID || old.Image != original.ControllerImage ||
		old.RestartCount == nil || *old.RestartCount != 0 ||
		old.State.Status != "exited" || old.State.Running || old.State.Pid != 0 || old.State.Paused || old.State.Restarting || old.State.Dead ||
		old.State.Error == nil || *old.State.Error != "" || startErr != nil || stopErr != nil || startOld.IsZero() ||
		!startOld.Before(review.IssuedAt) || stopOld.Before(review.IssuedAt) || !stopOld.Before(review.ExpiresAt) ||
		(r.RecoverySHA256 != "" && (recoveryStop.IsZero() || !stopOld.Equal(recoveryStop))) {
		return invalid()
	}
	ids := [3]string{candidate.GarmID, candidate.ControllerID, candidate.IngressID}
	images := [3]string{candidate.GarmImage, candidate.ControllerImage, candidate.IngressImage}
	var first, last time.Time
	for i, peer := range peers {
		at, e := time.Parse(time.RFC3339Nano, peer.State.StartedAt)
		if peer.ID != ids[i] || peer.Image != images[i] || peer.RestartCount == nil || *peer.RestartCount != 0 ||
			peer.State.Status != "running" || !peer.State.Running || peer.State.Pid != generation.PIDs[i] ||
			peer.State.Paused || peer.State.Restarting || peer.State.Dead || peer.State.Error == nil || *peer.State.Error != "" ||
			e != nil || at.IsZero() || !r.CompletedAt.Before(at) || at.After(now) {
			return invalid()
		}
		if first.IsZero() || at.Before(first) {
			first = at
		}
		if last.IsZero() || at.After(last) {
			last = at
		}
	}
	return first.UTC().Format(time.RFC3339Nano), last.UTC().Format(time.RFC3339Nano), nil
}

func observeRestartLifecycle(ctx context.Context, f *bootstrapFiles, d *restartDocker, r gatewaySuccessorReceipt, generation initialControllerURLGeneration) (string, string, error) {
	var review gatewaySuccessorReview
	var recovered gatewaySuccessorRecoveryReview
	raw, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
	if e != nil || hashBytes(raw) != r.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil || review.Exclusion == nil {
		return "", "", ErrBoundary
	}
	var stop time.Time
	if r.RecoverySHA256 != "" {
		raw, _, e = providerFile(f.root, successorRecoveryPrefix+"review.json", 1<<20, f.uid, false)
		if e != nil || hashBytes(raw) != r.RecoverySHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &recovered) != nil {
			return "", "", ErrBoundary
		}
		stop = recovered.Observation.OldFinishedAt
	}
	var old restartLifecycleState
	var peers [3]restartLifecycleState
	if initialReadDockerJSON(ctx, d, "/containers/"+r.Plan.Original.Original.Enrollment.Boundary.ControllerID+"/json", &old) != nil {
		return "", "", ErrBoundary
	}
	for i, id := range []string{r.Plan.Candidate.GarmID, r.Plan.Candidate.ControllerID, r.Plan.Candidate.IngressID} {
		if initialReadDockerJSON(ctx, d, "/containers/"+id+"/json", &peers[i]) != nil {
			return "", "", ErrBoundary
		}
	}
	return restartLifecycleTimes(r, review, stop, old, peers, generation, time.Now().UTC())
}

// Restart metadata is signed with the ordinary enrolled route review. It
// cannot be added to an old review, omitted from a restarted generation, or
// used with a dormant/non-successor plan.
func restartReviewTimes(o enrolledObservation, now time.Time) (time.Time, time.Time, bool) {
	if o.GatewaySuccessorRestartFromSHA256 == "" {
		return time.Time{}, time.Time{}, !postTerminalObservationPinned(o) && o.RestartFirstStartedAt == "" && o.RestartLastStartedAt == ""
	}
	first, e := time.Parse(time.RFC3339Nano, o.RestartFirstStartedAt)
	last, le := time.Parse(time.RFC3339Nano, o.RestartLastStartedAt)
	ok := digest.MatchString(o.GatewaySuccessorRestartFromSHA256) && digest.MatchString(o.GatewaySuccessorSHA256) &&
		digest.MatchString(o.PausedWriterSHA256) && o.PausedWriterBinding != "" &&
		o.GatewaySuccessorRestartFromSHA256 != o.Generation.PassthroughGeneration &&
		e == nil && le == nil && !first.IsZero() && !last.Before(first) && !last.After(now) &&
		first.UTC().Format(time.RFC3339Nano) == o.RestartFirstStartedAt && last.UTC().Format(time.RFC3339Nano) == o.RestartLastStartedAt
	return first, last, ok
}

func restartRouteEvidenceAfterStart(o enrolledObservation, evidence map[string][]byte, now time.Time) bool {
	_, last, ok := restartReviewTimes(o, now)
	if !ok {
		return false
	}
	if o.GatewaySuccessorRestartFromSHA256 == "" {
		return true
	}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		var ev initialControllerURLRouteEvidence
		if gatewayrpc.Decode(bytes.NewReader(evidence[role]), &ev) != nil || ev.Generation != o.Generation || !ev.ObservedAt.After(last) {
			return false
		}
	}
	return true
}

// Preserve all earlier completed same-successor continuations. A later
// generation must be fresh relative to ALL prior committed generations, not
// just the original gateway replacement (which would accept a partial
// restart following an earlier full restart). A pending different epoch is
// held for separate review. This is also an audit-prefix fence: the fresh
// writer must extend every prior same-successor reviewed proof intact.
func validateGatewayRestartHistory(f *bootstrapFiles, o enrolledObservation, currentWriter []byte, currentApproval ...*pilotApproval) error {
	if o.GatewaySuccessorRestartFromSHA256 == "" {
		return nil
	}
	dir, e := f.root.Open(".")
	if e != nil {
		return ErrBoundary
	}
	defer dir.Close()
	names, e := dir.Readdirnames(1025)
	if e != nil || len(names) > 1024 {
		return ErrBoundary
	}
	const prefix = "native-continuation-"
	const intentSuffix = "-intent.json"
	const completeSuffix = "-complete.json"
	intents, completes := map[string]bool{}, map[string]bool{}
	for _, name := range names {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		var suffix string
		switch {
		case strings.HasSuffix(name, intentSuffix):
			suffix = intentSuffix
		case strings.HasSuffix(name, completeSuffix):
			suffix = completeSuffix
		default:
			continue
		}
		id := strings.TrimSuffix(strings.TrimPrefix(name, prefix), suffix)
		if !digest.MatchString(id) {
			return ErrBoundary
		}
		if suffix == intentSuffix {
			intents[id] = true
		} else {
			completes[id] = true
		}
	}
	for id := range completes {
		if !intents[id] {
			return ErrBoundary
		}
	}
	for id := range intents {
		var r recoveryRecord
		if f.read(prefix+id+intentSuffix, &r) != nil || r.Observation.Generation.PassthroughGeneration != id {
			return ErrBoundary
		}
		old := r.Observation
		// A pre-successor continuation names the historical original
		// stock/gateway boundary. It remains intact but is not a
		// checkpoint for this replacement's process epochs.
		if old.GatewaySuccessorSHA256 == "" {
			continue
		}
		if old.GatewaySuccessorSHA256 != o.GatewaySuccessorSHA256 || old.Enable ||
			old.Initial != o.Initial || old.Pair != o.Pair || old.LineageID != o.LineageID ||
			old.JournalIdentity != o.JournalIdentity || old.PausedWriterSHA256 != o.PausedWriterSHA256 ||
			old.PausedWriterBinding != o.PausedWriterBinding || !postTerminalHistoryCompatible(old, o) ||
			(old.GatewaySuccessorRestartFromSHA256 != "" && old.GatewaySuccessorRestartFromSHA256 != o.GatewaySuccessorRestartFromSHA256) {
			return ErrBoundary
		}
		if old.Generation == o.Generation {
			// The existing same-generation intent/complete protocol
			// independently verifies this record for resume or enable.
			continue
		}
		var complete recoveryCompletion
		if !freshRestartForObservation(old.Generation, o) || !postTerminalHistoricalPeersAbsent(old.Generation, o) || !completes[id] ||
			f.read(prefix+id+completeSuffix, &complete) != nil || complete.IntentSHA256 != r.digest() || !digest.MatchString(complete.ReviewSHA256) {
			return ErrBoundary
		}
		priorWriter, e := historicalRestartRouteProof(f, old, complete.ReviewSHA256)
		if e != nil || currentWriter != nil && !prospectiveAuditExtends(priorWriter, currentWriter) {
			return ErrBoundary
		}
		if len(currentApproval) > 0 && currentApproval[0] != nil {
			raw, _, e := providerFile(f.root, old.reviewPrefix()+"review.json", 16384, f.uid, false)
			var prior initialCurrentControllerRouteReview
			if e != nil || hashBytes(raw) != complete.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &prior) != nil || prior.Pilot == nil || !monotonePostTerminalLease(*prior.Pilot, *currentApproval[0]) {
				return ErrBoundary
			}
		}

	}
	return nil
}

func historicalRestartRouteProof(f *bootstrapFiles, o enrolledObservation, pin string) ([]byte, error) {
	var intent initialControllerURLIntent
	var review initialCurrentControllerRouteReview
	read := func(name string, limit int64) ([]byte, error) {
		raw, _, e := providerFile(f.root, name, limit, f.uid, false)
		return raw, e
	}
	raw, e := read(o.reviewPrefix()+"review.json", 16384)
	pub, pe := read("controller-url-review-public.pem", 4096)
	sig, se := read(o.reviewPrefix()+"review.sig", 64)
	writer, we := read(o.reviewPrefix()+"writer.json", postTerminalWriterLimit(o))
	if e != nil || pe != nil || se != nil || we != nil || hashBytes(raw) != pin ||
		f.read("initial-controller-urls-intent.json", &intent) != nil || o.Initial != intent.ReviewSHA256 ||
		gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil || review.Pilot == nil || review.IssuedAt.After(time.Now().UTC()) {
		return nil, ErrBoundary
	}
	evidence := map[string][]byte{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		v, e := read(o.reviewPrefix()+role+"-evidence.json", 16384)
		if e != nil {
			return nil, ErrBoundary
		}
		evidence[role] = v
	}
	// A prior completed receipt is proof of a review that was valid when
	// committed. Verify its historical signature and scoped evidence at
	// issuance, never reuse its expired authority for the new generation.
	approval, e := checkPilotWriter(writer, o, review.IssuedAt)
	if e != nil {
		return nil, ErrBoundary
	}
	var trust, signature []byte
	if postTerminalObservationPinned(o) {
		trust, e = read(o.reviewPrefix()+postTerminalUpstreamEvidenceFile, postTerminalUpstreamEvidenceLimit)
		if e != nil {
			return nil, ErrBoundary
		}
		signature, e = read(o.reviewPrefix()+postTerminalUpstreamSignatureFile, 64)
		if e != nil {
			return nil, ErrBoundary
		}
	}
	deadline, e := applyPostTerminalUpstreamApproval(&approval, trust, signature, writer, review.IssuedAt)
	if e != nil || review.ExpiresAt.After(deadline) {
		return nil, ErrBoundary
	}

	if e != nil || *review.Pilot != approval ||
		!enrolledWriterExclusionAllowed(writer, o) ||
		!restartRouteEvidenceAfterStart(o, evidence, review.IssuedAt) ||
		review.ExpiresAt.After(approval.WriterObservedAt.Add(15*time.Minute)) ||
		verifyCurrentInitialRouteMaterial(raw, pub, sig, evidence, intent, intent.Review, o.Generation, review.IssuedAt) != nil {
		return nil, ErrBoundary
	}
	return writer, nil
}
