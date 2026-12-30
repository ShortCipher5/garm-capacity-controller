//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"reflect"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const successorRecoveryVersion = "managed-gateway-successor-observed-recovery/v1"
const successorRecoveryPrefix = successorPrefix + "recovery-"

type gatewaySuccessorRecoveryObservation struct {
	Version, PlanSHA256, IntentSHA256, OriginalReviewSHA256 string
	OriginalReview                                          gatewaySuccessorReview
	OriginalReviewSignature                                 []byte
	Generation                                              initialControllerURLGeneration
	OldFinishedAt, CandidateStartedAt                       time.Time
}
type gatewaySuccessorRecoveryReview struct {
	Observation                           gatewaySuccessorRecoveryObservation
	WriterSHA256                          string
	WriterAuditSequence                   int64
	WriterObservedAt, IssuedAt, ExpiresAt time.Time
}

// The interrupted operation is never retried. Accept exactly the synced
// stop acknowledgment and pending start; an acknowledgement is NOT synthesized.
func pendingGatewaySuccessor(f *bootstrapFiles, p GatewaySuccessorPlan) (gatewaySuccessorReceipt, string, error) {
	var intent gatewaySuccessorReceipt
	if f.read(successorPrefix+"intent.json", &intent) != nil || !p.valid() || !reflect.DeepEqual(intent.Plan, p) || !validSuccessorObservation(intent.Observation) || intent.Observation.PlanSHA256 != p.digest() || intent.Observation.Candidate != p.Candidate || intent.Observation.ExecutableSHA256 != p.ExecutableSHA256 || intent.Generation != (initialControllerURLGeneration{}) || !intent.CompletedAt.IsZero() || intent.RecoverySHA256 != "" || !digest.MatchString(intent.ReviewSHA256) {
		return intent, "", ErrBoundary
	}
	raw, _ := json.Marshal(intent)
	stored, _, e := providerFile(f.root, successorPrefix+"intent.json", 16384, f.uid, false)
	if e != nil || !bytes.Equal(raw, stored) {
		return intent, "", ErrBoundary
	}
	pin := hashBytes(raw)
	for _, x := range []struct {
		name string
		step restartStep
	}{
		{"0-pending.json", restartStep{Container: p.Original.Original.Enrollment.Boundary.ControllerID, Action: "stop"}},
		{"0-ack.json", restartStep{Container: p.Original.Original.Enrollment.Boundary.ControllerID, Action: "stop"}},
		{"1-pending.json", restartStep{Container: p.Candidate.ControllerID, Action: "start"}},
	} {
		var row gatewaySuccessorEffect
		stored, _, e := providerFile(f.root, successorPrefix+x.name, 16384, f.uid, false)
		expected, _ := json.Marshal(gatewaySuccessorEffect{pin, x.step})
		if e != nil || !bytes.Equal(stored, expected) || gatewayrpc.Decode(bytes.NewReader(stored), &row) != nil || row != (gatewaySuccessorEffect{pin, x.step}) {
			return intent, "", ErrBoundary
		}
	}
	for _, name := range []string{successorPrefix + "1-ack.json", successorPrefix + "complete.json", gatewaySuccessorAbortName(p.digest())} {
		if _, e := f.root.Lstat(name); !os.IsNotExist(e) {
			return intent, "", ErrBoundary
		}
	}
	return intent, pin, nil
}

// Validate the ORIGINAL signed review at its own issuance instant, not now.
// This does not authorize any effect: the independently reviewed new action
// can only record observed completion of an already-started exact candidate.
func historicalGatewaySuccessorReview(f *bootstrapFiles, intent gatewaySuccessorReceipt) (gatewaySuccessorReview, []byte, error) {
	var r gatewaySuccessorReview
	raw, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
	sig, _, se := providerFile(f.root, successorPrefix+"review.sig", ed25519.SignatureSize, f.uid, false)
	if e != nil || se != nil || gatewayrpc.Decode(bytes.NewReader(raw), &r) != nil || hashBytes(raw) != intent.ReviewSHA256 || r.Exclusion == nil || r.IssuedAt.IsZero() {
		return r, nil, ErrBoundary
	}
	canon, _ := json.Marshal(r)
	if !bytes.Equal(raw, canon) {
		return r, nil, ErrBoundary
	}
	checked, pin, e := verifyGatewaySuccessorReview(f, intent.Observation, r.IssuedAt)
	if e != nil || pin != intent.ReviewSHA256 || !reflect.DeepEqual(checked, r) {
		return r, nil, ErrBoundary
	}
	return r, sig, nil
}

func validRecoveryObservation(o gatewaySuccessorRecoveryObservation, pub ed25519.PublicKey) bool {
	r := o.OriginalReview
	raw, _ := json.Marshal(r)
	if o.Version != successorRecoveryVersion || !digest.MatchString(o.PlanSHA256) || !digest.MatchString(o.IntentSHA256) || hashBytes(raw) != o.OriginalReviewSHA256 || !ed25519.Verify(pub, raw, o.OriginalReviewSignature) || !validSuccessorObservation(r.Observation) || r.Observation.PlanSHA256 != o.PlanSHA256 || r.Exclusion == nil || r.Exclusion.PlanSHA256 != o.PlanSHA256 || r.Custody != (gatewaySuccessorCustody{}) || r.IssuedAt.IsZero() || !r.IssuedAt.Before(r.ExpiresAt) || r.ExpiresAt.After(r.Exclusion.HeldUntil) || r.WriterObservedAt.IsZero() || r.WriterObservedAt.Before(r.Exclusion.AcquiredAt) || r.WriterObservedAt.After(r.IssuedAt) || !r.ExpiresAt.Equal(r.WriterObservedAt.Add(15*time.Minute)) || r.WriterAuditSequence != r.Exclusion.AuditSequence || !digest.MatchString(r.WriterSHA256) || !sameRetainedStockAndIngress(r.Observation.Original.Generation, o.Generation) {
		return false
	}
	if o.OldFinishedAt.Before(r.IssuedAt) || !o.OldFinishedAt.Before(r.ExpiresAt) || o.CandidateStartedAt.Before(o.OldFinishedAt) || !o.CandidateStartedAt.Before(r.ExpiresAt) {
		return false
	}
	der, e := x509.MarshalPKIXPublicKey(pub)
	return e == nil && hashBytes(der) == r.Exclusion.ReviewKeySHA256
}

func checkedRecoveryWriter(o gatewaySuccessorRecoveryObservation, raw []byte, pub ed25519.PublicKey, now time.Time) (pilotApproval, error) {
	if !validRecoveryObservation(o, pub) {
		return pilotApproval{}, ErrBoundary
	}
	a, e := checkPilotWriter(raw, o.OriginalReview.Observation.Original, now)
	der, de := x509.MarshalPKIXPublicKey(pub)
	lock, le := checkedGatewaySuccessorExclusion(raw, o.OriginalReview.Observation, hashBytes(der), now, time.Time{})
	// Exclusion freezes all mutations, so the durable audit head is exact.
	// The original effect window can have expired, but the lock cannot.
	if e != nil || de != nil || le != nil || !reflect.DeepEqual(lock, o.OriginalReview.Exclusion) || a.WriterAuditSequence != o.OriginalReview.WriterAuditSequence || a.WriterObservedAt.Before(o.OriginalReview.WriterObservedAt) || a.WriterObservedAt.Before(o.CandidateStartedAt) {
		return pilotApproval{}, ErrBoundary
	}
	return a, nil
}

func SignGatewaySuccessorRecovery(key ed25519.PrivateKey, report, writer []byte) ([]byte, []byte, error) {
	var o gatewaySuccessorRecoveryObservation
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(report), &o) != nil {
		return nil, nil, ErrBoundary
	}
	now := time.Now().UTC()
	a, e := checkedRecoveryWriter(o, writer, key.Public().(ed25519.PublicKey), now)
	if e != nil {
		return nil, nil, ErrBoundary
	}
	raw, e := json.Marshal(gatewaySuccessorRecoveryReview{Observation: o, WriterSHA256: a.WriterSHA256, WriterAuditSequence: a.WriterAuditSequence, WriterObservedAt: a.WriterObservedAt, IssuedAt: now, ExpiresAt: a.WriterObservedAt.Add(15 * time.Minute)})
	if e != nil {
		return nil, nil, ErrBoundary
	}
	return raw, ed25519.Sign(key, raw), nil
}

func verifyGatewaySuccessorRecovery(f *bootstrapFiles, o gatewaySuccessorRecoveryObservation, at time.Time) (gatewaySuccessorRecoveryReview, string, error) {
	var r gatewaySuccessorRecoveryReview
	pub, _, e := readSuccessorReviewer(f)
	raw, _, re := providerFile(f.root, successorRecoveryPrefix+"review.json", 1<<20, f.uid, false)
	sig, _, se := providerFile(f.root, successorRecoveryPrefix+"review.sig", ed25519.SignatureSize, f.uid, false)
	w, _, we := providerFile(f.root, successorRecoveryPrefix+"writer.json", 1<<20, f.uid, false)
	prior, _, pe := providerFile(f.root, successorPrefix+"writer.json", 1<<20, f.uid, false)
	if e != nil || re != nil || se != nil || we != nil || pe != nil || !ed25519.Verify(pub, raw, sig) || gatewayrpc.Decode(bytes.NewReader(raw), &r) != nil || !reflect.DeepEqual(r.Observation, o) || r.IssuedAt.After(at) || !at.Before(r.ExpiresAt) || !prospectiveAuditExtends(prior, w) {
		return r, "", ErrBoundary
	}
	a, e := checkedRecoveryWriter(o, w, pub, r.IssuedAt)
	if e != nil || a.WriterSHA256 != r.WriterSHA256 || a.WriterAuditSequence != r.WriterAuditSequence || !a.WriterObservedAt.Equal(r.WriterObservedAt) || !r.ExpiresAt.Equal(a.WriterObservedAt.Add(15*time.Minute)) {
		return r, "", ErrBoundary
	}
	return r, hashBytes(raw), nil
}

// Exact daemon lifecycle timestamps must prove the original stop and pending
// candidate start actually happened in the historical approved effect window.
func pendingGatewayLifecycle(ctx context.Context, d *restartDocker, p GatewaySuccessorPlan, r gatewaySuccessorReview) (time.Time, time.Time, error) {
	var z time.Time
	var old, next struct {
		ID    string
		State struct {
			Status                            string
			Running, Paused, Restarting, Dead bool
			Pid                               int
			Error                             *string
			StartedAt, FinishedAt             string
		}
	}
	s := p.Original.Original.Enrollment.Boundary
	if initialReadDockerJSON(ctx, d, "/containers/"+s.ControllerID+"/json", &old) != nil || old.ID != s.ControllerID ||
		initialReadDockerJSON(ctx, d, "/containers/"+p.Candidate.ControllerID+"/json", &next) != nil || next.ID != p.Candidate.ControllerID ||
		old.State.Status != "exited" || old.State.Running || old.State.Pid != 0 || old.State.Paused || old.State.Restarting || old.State.Dead || old.State.Error == nil || *old.State.Error != "" ||
		next.State.Status != "running" || !next.State.Running || next.State.Pid <= 1 || next.State.Paused || next.State.Restarting || next.State.Dead || next.State.Error == nil || *next.State.Error != "" {
		return z, z, ErrBoundary
	}
	stop, e := time.Parse(time.RFC3339Nano, old.State.FinishedAt)
	began, be := time.Parse(time.RFC3339Nano, old.State.StartedAt)
	start, se := time.Parse(time.RFC3339Nano, next.State.StartedAt)
	if e != nil || be != nil || se != nil || began.IsZero() || !began.Before(r.IssuedAt) || stop.Before(r.IssuedAt) || !stop.Before(r.ExpiresAt) || start.Before(stop) || !start.Before(r.ExpiresAt) {
		return z, z, ErrBoundary
	}
	return stop.UTC(), start.UTC(), nil
}

// Native readback uses only the already-running successor. The original relay
// is intentionally generation-revoked; no replacement relay or Docker effect
// is performed here. The immutable stock identity and original settings
// journal are independently rebound to the current authenticated stock.
// Only the no-effect recovery path may measure the retained firewall after
// the original relay expires. The caller has independently verified the
// historical signed effect review; its exact immutable plan pins the config.
// This does not renew the relay, authorize a listener or permit any role route.
func observeHistoricalRetainedStockFirewall(ctx context.Context, p GatewaySuccessorPlan, review gatewaySuccessorReview, measure func(context.Context, StockEgressConfig, initialControllerURLGeneration, time.Time) (string, error)) (string, error) {
	c := p.Original.Relay.Config
	g := review.Observation.Original.Generation
	at := review.IssuedAt
	if review.Observation.PlanSHA256 != p.digest() || at.IsZero() || at.After(time.Now().UTC()) || !at.Before(review.ExpiresAt) ||
		c.WriterEndpoint != "" || c.OwnerAEndpoint != "" || c.OwnerBEndpoint != "" || c.IngressPeer != "" || c.Boundary.GarmID != g.StockID || c.NetworkID != g.NetworkID || c.validateAt(at) != nil {
		return "", ErrBoundary
	}
	return measure(ctx, c, g, at)
}

func observePendingGatewaySuccessor(ctx context.Context, p GatewaySuccessorPlan, f *bootstrapFiles, j *pilotJournal, s *Session, d *restartDocker) (gatewaySuccessorRecoveryObservation, error) {
	var z gatewaySuccessorRecoveryObservation
	intent, ih, e := pendingGatewaySuccessor(f, p)
	if e != nil || !j.current() || j.identity != intent.Observation.Original.JournalIdentity || !noEnableEffects(f) || !onlyExpectedAttempts(f, p.Original.Original.Enrollment) || initialGatewayAbsent(p.Candidate) != nil {
		return z, ErrBoundary
	}
	review, sig, e := historicalGatewaySuccessorReview(f, intent)
	if e != nil {
		return z, ErrBoundary
	}
	oldFinished, candidateStarted, e := pendingGatewayLifecycle(ctx, d, p, review)
	if e != nil {
		return z, ErrBoundary
	}
	r, h, e := gatewaySuccessorHistorical(f, p)
	historyRaw, _ := json.Marshal(r)
	o := intent.Observation
	if e != nil || h != o.HistoricalReceiptSHA256 || hashBytes(historyRaw) != o.HistoricalIntentSHA256 {
		return z, ErrBoundary
	}
	g, e := measuredControllerGeneration(ctx, s, o.Original.Generation.NetworkID)
	if e != nil || !sameRetainedStockAndIngress(o.Original.Generation, g) || gatewaySuccessorRunningExecutable(p.Candidate, g, p.ExecutableSHA256) != nil || retainedStockDB(ctx, r, g) != nil {
		return z, ErrBoundary
	}
	checkPeers := func() error {
		if stop, start, e := pendingGatewayLifecycle(ctx, d, p, review); e != nil || !stop.Equal(oldFinished) || !start.Equal(candidateStarted) {
			return ErrBoundary
		}
		if ctx.Err() != nil || !j.current() || !noEnableEffects(f) || initialGatewayAbsent(p.Candidate) != nil {
			return ErrBoundary
		}
		for _, i := range []int{0, 2} {
			id := []string{p.Candidate.GarmID, p.Candidate.ControllerID, p.Candidate.IngressID}[i]
			row, e := d.inspect(ctx, id)
			if e != nil || !row.State.Running || row.State.Pid != g.PIDs[i] || !matchesEnrolledDefinition(row, r.Evidence.Definitions[i]) {
				return ErrBoundary
			}
			start, e := processStartTime(row.State.Pid)
			if e != nil || start != g.Starts[i] {
				return ErrBoundary
			}
		}
		old, e := d.inspect(ctx, p.Original.Original.Enrollment.Boundary.ControllerID)
		if e != nil || old.State.Running || old.State.Pid != 0 || old.State.Paused || old.State.Restarting || old.State.Dead || !matchesEnrolledDefinition(old, r.Evidence.Definitions[1]) {
			return ErrBoundary
		}
		row, oldDef, full, e := inspectGatewayDefinition(ctx, d, p, r.Evidence.Definitions[1], o.FullDefinitionSHA256)
		if e != nil || !row.State.Running || row.State.Pid != g.PIDs[1] || initialDefinitionHash(row) != o.CandidateDefinitionSHA256 || oldDef != o.OriginalDefinitionSHA256 || full != o.FullDefinitionSHA256 {
			return ErrBoundary
		}
		start, e := processStartTime(row.State.Pid)
		if e != nil || start != g.Starts[1] {
			return ErrBoundary
		}
		if firewall, e := observeHistoricalRetainedStockFirewall(ctx, p, review, observeRetainedStockFirewallAt); e != nil || firewall != o.StockOnlyFirewallSHA256 {
			return ErrBoundary
		}
		return nil
	}
	if checkPeers() != nil {
		return z, ErrBoundary
	}
	mounted, e := measureSealedDirectory(fmt.Sprintf("/proc/%d/root/etc/garm", g.PIDs[0]))
	live, le := measureStockConfiguration(p.Candidate)
	if e != nil || le != nil || !reflect.DeepEqual(mounted, r.Stage.Sealed) || !reflect.DeepEqual(live, r.Stage.Sealed) || validateSealedConfigSet(r.Stage.Sealed, r.Stage.Names) != nil || verifyProviderExecutableAtPID(g.PIDs[0], r.Stage.BridgeSHA256) != nil {
		return z, ErrBoundary
	}
	originalSpec := p.Original.Original.Enrollment.Boundary
	commissioning, actual, e := commissionedControllerGeneration(f, originalSpec, false, func(network string) (initialControllerURLGeneration, error) {
		return measuredControllerGeneration(ctx, s, network)
	}, func() (initialControllerURLState, error) { return initialControllerURLRead(ctx, s) })
	if e != nil || actual != g || commissioning.ReviewSHA256 != o.Original.Initial || r.Evidence.ReviewSHA256 != commissioning.ReviewSHA256 {
		return z, ErrBoundary
	}
	x := s.enrollmentTransport(g.PassthroughGeneration, false, time.Time{})
	if p.Original.Original.inventory(ctx, x, o.Original.Pair, 0) != nil || pilotHistoryEmpty(ctx, x) != nil || p.Original.Original.preflightTemplates(ctx, x) != nil || checkPeers() != nil {
		return z, ErrBoundary
	}
	return gatewaySuccessorRecoveryObservation{Version: successorRecoveryVersion, PlanSHA256: p.digest(), IntentSHA256: ih, OriginalReviewSHA256: intent.ReviewSHA256, OriginalReview: review, OriginalReviewSignature: sig, Generation: g, OldFinishedAt: oldFinished, CandidateStartedAt: candidateStarted}, nil
}

// RecoverGatewaySuccessor produces a distinct observed-completion receipt.
// It never calls Docker transition, never creates 1-ack, never resumes the
// writer, and never authorizes a new effect after the original review expiry.
func RecoverGatewaySuccessor(ctx context.Context, p GatewaySuccessorPlan, inspect bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !p.valid() {
		return nil, ErrBoundary
	}
	f, e := openBootstrapFiles(p.Candidate.AdminSecretDirectory, 0)
	if e != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	l, e := lockProviderTransition(f)
	if e != nil {
		return nil, ErrBoundary
	}
	defer l.Close()
	if _, e = f.root.Lstat(successorRecoveryPrefix + "complete.json"); !os.IsNotExist(e) {
		return nil, ErrBoundary
	}
	intent, _, e := pendingGatewaySuccessor(f, p)
	if e != nil {
		return nil, ErrBoundary
	}
	s, e := OpenSession(ctx, p.Candidate)
	if e != nil {
		return nil, ErrBoundary
	}
	defer s.Close()
	if ValidateSupervisorFilePath(p.Original.Journal) != nil {
		return nil, ErrBoundary
	}
	j, e := lockPilotJournal(ctx, p.Original.Journal, p.Original.JournalLineage, s.Identity())
	if e != nil {
		return nil, ErrBoundary
	}
	defer j.close()
	d, e := openRestartDocker(p.Candidate.DockerSocket)
	if e != nil {
		return nil, ErrBoundary
	}
	defer d.transport.CloseIdleConnections()
	o, e := observePendingGatewaySuccessor(ctx, p, f, j, s, d)
	if e != nil {
		return nil, ErrBoundary
	}
	if inspect {
		return json.Marshal(o)
	}
	review, pin, e := verifyGatewaySuccessorRecovery(f, o, time.Now().UTC())
	if e != nil {
		return nil, ErrBoundary
	}
	ctx, cancel := context.WithDeadline(ctx, review.ExpiresAt)
	defer cancel()
	next, e := observePendingGatewaySuccessor(ctx, p, f, j, s, d)
	if e != nil || !reflect.DeepEqual(next, o) {
		return nil, ErrBoundary
	}
	if _, p2, e := verifyGatewaySuccessorRecovery(f, o, time.Now().UTC()); e != nil || p2 != pin || ctx.Err() != nil {
		return nil, ErrBoundary
	}
	r := gatewaySuccessorReceipt{Plan: p, Observation: intent.Observation, ReviewSHA256: intent.ReviewSHA256, Generation: o.Generation, CompletedAt: time.Now().UTC(), RecoverySHA256: pin}
	if !r.CompletedAt.Before(review.ExpiresAt) || f.create(successorRecoveryPrefix+"complete.json", r) != nil {
		return nil, ErrBoundary
	}
	return json.Marshal(map[string]string{"gateway_successor_sha256": r.digest()})
}

func readGatewaySuccessorCompletion(f *bootstrapFiles) (gatewaySuccessorReceipt, error) {
	var r gatewaySuccessorReceipt
	e := f.read(successorPrefix+"complete.json", &r)
	if e == nil {
		if r.RecoverySHA256 != "" {
			return r, ErrBoundary
		}
		if _, e := f.root.Lstat(successorRecoveryPrefix + "complete.json"); !os.IsNotExist(e) {
			return r, ErrBoundary
		}
		return r, nil
	}
	if !os.IsNotExist(e) {
		return r, ErrBoundary
	}
	if f.read(successorRecoveryPrefix+"complete.json", &r) != nil || !digest.MatchString(r.RecoverySHA256) {
		return r, ErrBoundary
	}
	return r, nil
}
