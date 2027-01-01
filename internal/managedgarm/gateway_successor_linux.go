//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"reflect"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

const successorPrefix = "native-gateway-successor-"

// PausedPilotWriterBinding is the exact independently reviewed active writer,
// not a dormant ledger and not permission to resume the writer.
type PausedPilotWriterBinding struct {
	AuthorityID, QualificationID, GroupID                                      string
	GatewayClientLeafSHA256, AllocatorClientLeafSHA256, WriterServerLeafSHA256 string
	Generation                                                                 uint64
	PauseOperationSequence                                                     int64
	LedgerDevice, LedgerInode, IdentityDevice, IdentityInode                   uint64
	ActivationSHA256, PauseOperationSHA256                                     string
	BirthReceiptSHA256                                                         [2]string
	RepositoryNumericIDs                                                       [2]int64
	ProviderNames, ProviderClientLeaves                                        [2]string
	Hosts                                                                      [2]string
	Repositories                                                               [2]string
}

func (p PausedPilotWriterBinding) validate(pair poolPair, lineage string) (string, error) {
	if !digest.MatchString(p.GatewayClientLeafSHA256) || !digest.MatchString(p.AllocatorClientLeafSHA256) || !digest.MatchString(p.WriterServerLeafSHA256) || p.GatewayClientLeafSHA256 == p.AllocatorClientLeafSHA256 || p.GatewayClientLeafSHA256 == p.WriterServerLeafSHA256 || p.AllocatorClientLeafSHA256 == p.WriterServerLeafSHA256 || !digest.MatchString(lineage) || !digest.MatchString(p.AuthorityID) || !digest.MatchString(p.QualificationID) || !stockUUID(p.GroupID) || p.Generation == 0 || p.PauseOperationSequence <= 0 || p.LedgerInode == 0 || p.IdentityInode == 0 || !digest.MatchString(p.ActivationSHA256) || !digest.MatchString(p.PauseOperationSHA256) || p.Repositories != pair.Binding.Repositories || p.Hosts[0] == p.Hosts[1] || p.Repositories[0] == p.Repositories[1] || pair.IDs[0] == pair.IDs[1] {
		return "", ErrBoundary
	}
	for i := range pair.IDs {
		if !stockUUID(pair.IDs[i]) || !pilotSetting(p.Hosts[i]) || !stockUUID(p.Repositories[i]) || !digest.MatchString(p.BirthReceiptSHA256[i]) || p.RepositoryNumericIDs[i] <= 0 || !providerName.MatchString(p.ProviderNames[i]) || !digest.MatchString(p.ProviderClientLeaves[i]) {
			return "", ErrBoundary
		}
	}
	b, _ := json.Marshal(p)
	return hashBytes(b), nil
}
func pausedWriterMatches(w admission.PilotWriterObservation, o enrolledObservation) bool {
	binding, pin := o.PausedWriterBinding, o.PausedWriterSHA256
	if postTerminalObservationPinned(o) {
		if !postTerminalWriterValid(w, o) {
			return false
		}
		binding, pin = o.EffectivePausedWriterBinding, o.EffectivePausedWriterSHA256
	} else if w.Prospective != nil && w.Prospective.PostTerminalRenewal != nil {
		return false
	}
	var p PausedPilotWriterBinding
	if gatewayrpc.Decode(bytes.NewReader([]byte(binding)), &p) != nil {
		return false
	}
	d, e := p.validate(o.Pair, o.LineageID)
	s := w.Status
	b := w.Prospective
	if e != nil || d != pin || b == nil || len(w.DormantPools) != 0 || s.State != "grants_paused" || !s.Activated || !s.GrantsPaused || s.Generation != p.Generation || s.AuthorityID != p.AuthorityID || s.QualificationID != p.QualificationID || s.ControllerID != o.Generation.ControllerUUID || len(s.GroupCharged) != 1 || len(s.GuardedDirPools) != 0 {
		return false
	}
	if b.AuthorityID != s.AuthorityID || b.Generation != s.Generation || b.LineageID != s.LineageID || b.ControllerID != s.ControllerID || b.QualificationID != s.QualificationID || b.GatewayClientLeafSHA256 != p.GatewayClientLeafSHA256 || b.AllocatorClientLeafSHA256 != p.AllocatorClientLeafSHA256 || b.ActivationSHA256 != p.ActivationSHA256 || b.PauseOperationSHA256 != p.PauseOperationSHA256 || b.PauseOperationSequence != p.PauseOperationSequence || b.LedgerDevice != p.LedgerDevice || b.LedgerInode != p.LedgerInode || b.IdentityDevice != p.IdentityDevice || b.IdentityInode != p.IdentityInode || b.AuditSequence < s.AuditSequence || s.AuditSequence < p.PauseOperationSequence || !b.ValidAuditSuffix() || b.ObservedAt.Before(w.ObservedAt) || len(b.BirthScopes) != 2 {
		return false
	}
	n, ok := s.GroupCharged[p.GroupID]
	if !ok || n != 0 {
		return false
	}
	seen := map[string]bool{}
	for _, row := range b.BirthScopes {
		i := -1
		for j, id := range o.Pair.IDs {
			if id == row.PoolID {
				i = j
			}
		}
		if i < 0 || seen[row.PoolID] || row.RepositoryID != p.Repositories[i] || row.Host != p.Hosts[i] || row.GroupID != p.GroupID || row.RepositoryNumericID != p.RepositoryNumericIDs[i] || row.ProviderName != p.ProviderNames[i] || row.ProviderClientLeaf != p.ProviderClientLeaves[i] || row.BirthReceiptSHA256 != p.BirthReceiptSHA256[i] {
			return false
		}
		seen[row.PoolID] = true
	}
	return true
}

// GatewaySuccessorPlan pins a single candidate, preserving the original
// enrolled plan and all historical digests. Only the gateway ID/image change.
type GatewaySuccessorPlan struct {
	Original         EnrolledControllerPlan
	Candidate        Specification
	ExecutableSHA256 string
}
type gatewaySuccessorObservation struct {
	Version                   string
	PlanSHA256                string
	Original                  enrolledObservation
	Candidate                 Specification
	CandidateDefinitionSHA256 string
	OriginalDefinitionSHA256  string
	FullDefinitionSHA256      string
	ExecutableSHA256          string
	HistoricalReceiptSHA256   string
	HistoricalIntentSHA256    string
	StockOnlyFirewallSHA256   string
}

// Custody is independently asserted by the reviewer with operator-side
// exclusive key custody. The E supervisor cannot authenticate the remote
// operator directly without breaking key isolation; the signed, time-limited
// custody assertion is mandatory and cannot be inferred from a pause flag.
type gatewaySuccessorCustody struct {
	WriterSHA256                 string
	NoConcurrentWriterOperations bool
	HeldUntil                    time.Time
}
type gatewaySuccessorReview struct {
	Observation                           gatewaySuccessorObservation
	WriterSHA256                          string
	WriterAuditSequence                   int64
	Custody                               gatewaySuccessorCustody
	Exclusion                             *admission.GatewaySuccessorExclusion `json:",omitempty"`
	WriterObservedAt, IssuedAt, ExpiresAt time.Time
}
type gatewaySuccessorReceipt struct {
	Plan           GatewaySuccessorPlan
	Observation    gatewaySuccessorObservation
	ReviewSHA256   string
	Generation     initialControllerURLGeneration
	CompletedAt    time.Time
	RecoverySHA256 string `json:",omitempty"`
}
type gatewaySuccessorEffect struct {
	IntentSHA256 string
	Step         restartStep
}

func (p GatewaySuccessorPlan) valid() bool {
	o := p.Original.Original.Enrollment.Boundary
	c := p.Candidate
	if !validSpec(o) || !validSpec(c) || !o.GuardedDirStagedGateway || p.Original.Enable || p.Original.PausedWriter == nil || p.Original.GatewaySuccessorSHA256 != "" || p.Original.GatewaySuccessorRestartFromSHA256 != "" || p.Original.postTerminalPinned() || p.Original.WriterOnlyRoutes || !digest.MatchString(p.ExecutableSHA256) || o.ControllerID == c.ControllerID || o.ControllerImage == c.ControllerImage {
		return false
	}
	c.ControllerID, c.ControllerImage = o.ControllerID, o.ControllerImage
	return c == o
}
func (p GatewaySuccessorPlan) digest() string    { b, _ := json.Marshal(p); return hashBytes(b) }
func (r gatewaySuccessorReceipt) digest() string { b, _ := json.Marshal(r); return hashBytes(b) }
func matchesCurrentEnrolledDefinition(row container, i int, old Specification, want string) bool {
	if i == 1 {
		row.ID, row.Image = old.ControllerID, old.ControllerImage
	}
	return matchesEnrolledDefinition(row, want)
}
func sameRetainedStockAndIngress(a, b initialControllerURLGeneration) bool {
	return a.StockID == b.StockID && a.ControllerUUID == b.ControllerUUID && a.Namespace == b.Namespace && a.NamespaceDev == b.NamespaceDev && a.NamespaceInode == b.NamespaceInode && a.NetworkID == b.NetworkID && a.BootID == b.BootID && a.PassthroughGeneration != b.PassthroughGeneration && a.PIDs[0] == b.PIDs[0] && a.PIDs[2] == b.PIDs[2] && a.Starts[0] == b.Starts[0] && a.Starts[2] == b.Starts[2] && b.PIDs[1] > 1 && b.Starts[1] > a.Starts[1]
}

type successorFullDefinition struct {
	Config     map[string]json.RawMessage
	HostConfig map[string]json.RawMessage
}

func checkedSuccessorDefinitions(old, next successorFullDefinition) (string, error) {
	if old.Config == nil || next.Config == nil || old.HostConfig == nil || next.HostConfig == nil {
		return "", ErrBoundary
	}
	// The sole permitted Config difference is Docker's image selector. Actual
	// image IDs are pinned independently in the typed candidate and original.
	delete(old.Config, "Image")
	delete(next.Config, "Image")
	if !reflect.DeepEqual(old, next) {
		return "", ErrBoundary
	}
	var rp struct {
		Name              string
		MaximumRetryCount int
	}
	var auto bool
	if json.Unmarshal(next.HostConfig["RestartPolicy"], &rp) != nil || (rp.Name != "no" && rp.Name != "") || rp.MaximumRetryCount != 0 || json.Unmarshal(next.HostConfig["AutoRemove"], &auto) != nil || auto {
		return "", ErrBoundary
	}
	raw, e := json.Marshal(next)
	if e != nil {
		return "", ErrBoundary
	}
	return hashBytes(raw), nil
}

// Docker rejects an explicit hostname together with container:<id> at create.
// A never-started container instead has its own ID prefix; at start Docker
// copies hostname and domainname from the joined stock container. The signed
// full-definition hash remains the exact dormant representation (except Image).
func checkedSharedGatewayDefinitions(old, next, stock successorFullDefinition, stockID string, candidate container, committed ...string) (string, error) {
	return checkedSharedGatewayDefinitionState(old, next, stock, stockID, candidate, false, committed...)
}

// Only the dedicated post-terminal reader may validate an exited, previously
// started candidate. The caller separately checks authenticated stop history.
func checkedSharedGatewayDefinitionState(old, next, stock successorFullDefinition, stockID string, candidate container, allowStopped bool, committed ...string) (string, error) {

	if !digest.MatchString(stockID) || !digest.MatchString(candidate.ID) || stockID == candidate.ID ||
		old.Config == nil || next.Config == nil || stock.Config == nil {
		return "", ErrBoundary
	}
	value := func(m map[string]json.RawMessage, k string) (string, bool) {
		var v string
		raw, ok := m[k]
		if !ok || len(raw) == 0 || raw[0] != '"' || json.Unmarshal(raw, &v) != nil {
			return "", false
		}
		return v, true
	}
	mode := "container:" + stockID
	for _, h := range []map[string]json.RawMessage{old.HostConfig, next.HostConfig} {
		if v, ok := value(h, "NetworkMode"); !ok || v != mode {
			return "", ErrBoundary
		}
	}
	host, ok := value(stock.Config, "Hostname")
	domain, dok := value(stock.Config, "Domainname")
	if !ok || host == "" || !dok {
		return "", ErrBoundary
	}
	oh, hok := value(old.Config, "Hostname")
	od, ook := value(old.Config, "Domainname")
	nh, nok := value(next.Config, "Hostname")
	nd, ndok := value(next.Config, "Domainname")
	if !hok || !ook || !nok || !ndok || oh != host || od != domain || nd != domain {
		return "", ErrBoundary
	}
	const neverStarted = "0001-01-01T00:00:00Z"
	dormantHost := candidate.ID[:12]
	state := candidate.State
	if state.Paused || state.Restarting || state.Dead {
		return "", ErrBoundary
	}
	priorRan := state.Running || allowStopped && state.Status == "exited" && state.Pid == 0 && state.StartedAt != "" && state.StartedAt != neverStarted
	if state.Running {
		if state.Status != "running" || state.Pid <= 1 || state.StartedAt == "" || state.StartedAt == neverStarted || nh != host {
			return "", ErrBoundary
		}
	} else if priorRan {
		if nh != host {
			return "", ErrBoundary
		}
	} else if state.Status != "created" || state.Pid != 0 || state.StartedAt != neverStarted || nh != dormantHost {
		return "", ErrBoundary
	}
	// Project only the proven Docker-generated hostname to the exact reviewed
	// dormant value. Keep all other fields strict apart from the bounded
	// Moby create default below.
	copyFields := func(m map[string]json.RawMessage) map[string]json.RawMessage {
		n := make(map[string]json.RawMessage, len(m))
		for k, v := range m {
			n[k] = v
		}
		return n
	}
	old.Config, next.Config = copyFields(old.Config), copyFields(next.Config)
	raw, _ := json.Marshal(dormantHost)
	if !priorRan && !bytes.Equal(next.Config["Hostname"], raw) {
		return "", ErrBoundary
	}
	old.Config["Hostname"] = raw
	next.Config["Hostname"] = raw
	// Moby 26 adaptContainerSettings defaults a nil OomKillDisable pointer
	// to false on create. Accept only this literal directional default with
	// explicit numeric zero Memory on both inspect responses. Preserve the
	// actual candidate bytes in the signed definition.
	if bytes.Equal(old.HostConfig["OomKillDisable"], []byte("null")) &&
		bytes.Equal(next.HostConfig["OomKillDisable"], []byte("false")) &&
		bytes.Equal(old.HostConfig["Memory"], []byte("0")) &&
		bytes.Equal(next.HostConfig["Memory"], []byte("0")) {
		old.HostConfig = copyFields(old.HostConfig)
		old.HostConfig["OomKillDisable"] = json.RawMessage("false")
	}
	// Docker may restore the original nil pointer when starting a no-limit
	// candidate. The dormant false commitment is still required, not a new
	// hash over the running representation. Prove the exact narrow
	// projection against the prior signed hash; never guess a commitment.
	if priorRan && len(committed) == 1 && digest.MatchString(committed[0]) &&
		bytes.Equal(old.HostConfig["OomKillDisable"], []byte("null")) &&
		bytes.Equal(next.HostConfig["OomKillDisable"], []byte("null")) &&
		bytes.Equal(old.HostConfig["Memory"], []byte("0")) &&
		bytes.Equal(next.HostConfig["Memory"], []byte("0")) {
		a, b := old, next
		a.Config, b.Config = copyFields(old.Config), copyFields(next.Config)
		a.HostConfig, b.HostConfig = copyFields(old.HostConfig), copyFields(next.HostConfig)
		a.HostConfig["OomKillDisable"], b.HostConfig["OomKillDisable"] = json.RawMessage("false"), json.RawMessage("false")
		if hash, err := checkedSuccessorDefinitions(a, b); err == nil && hash == committed[0] {
			return hash, nil
		}
	}
	hash, err := checkedSuccessorDefinitions(old, next)
	if len(committed) > 0 && (len(committed) != 1 || !digest.MatchString(committed[0]) || hash != committed[0]) {
		return "", ErrBoundary
	}
	return hash, err
}

// A failed Docker start can leave status=created and StartedAt zero. Bind
// the additional native lifecycle metadata without changing historical hashes.
func checkGatewayCandidateRawState(state json.RawMessage, restartCount *int, candidate container) error {
	var raw struct {
		Error      *string
		ExitCode   *int
		FinishedAt *string
	}
	if json.Unmarshal(state, &raw) != nil || restartCount == nil || *restartCount != 0 ||
		raw.Error == nil || *raw.Error != "" || raw.ExitCode == nil || *raw.ExitCode != 0 ||
		raw.FinishedAt == nil || *raw.FinishedAt != "0001-01-01T00:00:00Z" {
		return ErrBoundary
	}
	if candidate.State.Running {
		at, err := time.Parse(time.RFC3339Nano, candidate.State.StartedAt)
		if err != nil || at.IsZero() {
			return ErrBoundary
		}
	}
	return nil
}

func inspectGatewayDefinition(ctx context.Context, d *restartDocker, p GatewaySuccessorPlan, definition string, committed ...string) (container, string, string, error) {
	return inspectGatewayDefinitionMeasured(ctx, d, p, definition, "", committed...)
}

// Only an explicitly requalified restart may project Docker's zero-length
// DNS serialization to the exact previously signed definition hash.
func inspectGatewayDefinitionMeasured(ctx context.Context, d *restartDocker, p GatewaySuccessorPlan, definition, restartOldDefinition string, committed ...string) (container, string, string, error) {
	c, e := d.inspect(ctx, p.Candidate.ControllerID)
	spec := p.Original.Original.Enrollment.Boundary
	if e != nil || c.Image != p.Candidate.ControllerImage || !matchesCurrentEnrolledDefinition(c, 1, spec, definition) {
		return container{}, "", "", ErrBoundary
	}
	oldRow, e := d.inspect(ctx, spec.ControllerID)
	if e != nil || oldRow.Image != spec.ControllerImage || !matchesEnrolledDefinition(oldRow, definition) {
		return container{}, "", "", ErrBoundary
	}
	var old, next, stock struct {
		ID, Image    string
		State        json.RawMessage
		RestartCount *int
		successorFullDefinition
	}
	if initialReadDockerJSON(ctx, d, "/containers/"+spec.ControllerID+"/json", &old) != nil || old.ID != spec.ControllerID || old.Image != spec.ControllerImage ||
		initialReadDockerJSON(ctx, d, "/containers/"+p.Candidate.ControllerID+"/json", &next) != nil || next.ID != p.Candidate.ControllerID || next.Image != p.Candidate.ControllerImage ||
		initialReadDockerJSON(ctx, d, "/containers/"+spec.GarmID+"/json", &stock) != nil || stock.ID != spec.GarmID || stock.Image != spec.GarmImage {
		return container{}, "", "", ErrBoundary
	}
	var oldState, nextState, stockState container
	if json.Unmarshal(old.State, &oldState.State) != nil || oldState.State != oldRow.State ||
		json.Unmarshal(next.State, &nextState.State) != nil || nextState.State != c.State || checkGatewayCandidateRawState(next.State, next.RestartCount, c) != nil ||
		json.Unmarshal(stock.State, &stockState.State) != nil || !stockState.State.Running || stockState.State.Status != "running" ||
		stockState.State.Pid <= 1 || stockState.State.Paused || stockState.State.Restarting || stockState.State.Dead {
		return container{}, "", "", ErrBoundary
	}
	full, e := checkedSharedGatewayDefinitions(old.successorFullDefinition, next.successorFullDefinition, stock.successorFullDefinition, spec.GarmID, c, committed...)
	oldDefinition := initialDefinitionHash(oldRow)
	if restartOldDefinition != "" {
		if len(committed) != 1 || !matchesEnrolledDefinition(oldRow, restartOldDefinition) {
			return container{}, "", "", ErrBoundary
		}
		oldDefinition = restartOldDefinition
		if e != nil {
			full, e = checkedRestartSharedGatewayDefinitions(old.successorFullDefinition, next.successorFullDefinition, stock.successorFullDefinition, spec.GarmID, c, committed[0])
		}
	}
	if e != nil {
		return container{}, "", "", ErrBoundary
	}
	return c, oldDefinition, full, nil
}
func gatewaySuccessorRunningExecutable(spec Specification, g initialControllerURLGeneration, expected string) error {
	pid := g.PIDs[1]
	root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil {
		return ErrBoundary
	}
	defer root.Close()
	exe, err := providerExecutable(root, "usr/local/bin/capacity-gateway", expected)
	live, e := os.Stat(fmt.Sprintf("/proc/%d/exe", pid))
	if err != nil || e != nil || !os.SameFile(exe, live) {
		return ErrBoundary
	}
	return nil
}
func gatewaySuccessorHistorical(f *bootstrapFiles, p GatewaySuccessorPlan) (initialProviderJournal, string, error) {
	var r initialProviderJournal
	if _, err := readInitialProviderTransitionEvidence(f, p.Original.Original.Enrollment.Boundary); err != nil {
		return r, "", ErrBoundary
	}
	if f.read("initial-provider-transition-intent.json", &r) != nil || r.Evidence == nil || r.Stage == nil {
		return r, "", ErrBoundary
	}
	raw, _, err := providerFile(f.root, "initial-provider-transition-complete.json", 1<<20, f.uid, false)
	if err != nil {
		return r, "", ErrBoundary
	}
	return r, hashBytes(raw), nil
}

// Observe just the retained stock and ingress namespace during the interval
// when neither gateway may be running. Never manufacture a complete three-way
// observation or reuse a stale namespace file descriptor.
func observeRetainedStockFirewall(ctx context.Context, c StockEgressConfig, g initialControllerURLGeneration) (string, error) {
	return observeRetainedStockFirewallAt(ctx, c, g, time.Now().UTC())
}

func observeRetainedStockFirewallAt(ctx context.Context, c StockEgressConfig, g initialControllerURLGeneration, at time.Time) (string, error) {
	if c.WriterEndpoint != "" || c.OwnerAEndpoint != "" || c.OwnerBEndpoint != "" || c.IngressPeer != "" || c.Boundary.GarmID != g.StockID || c.NetworkID != g.NetworkID {
		return "", ErrBoundary
	}
	boot, e := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if e != nil || strings.TrimSpace(string(boot)) != g.BootID {
		return "", ErrBoundary
	}
	verify := func() error {
		for _, i := range []int{0, 2} {
			pid := g.PIDs[i]
			start, e := processStartTime(pid)
			path := fmt.Sprintf("/proc/%d/ns/net", pid)
			ns, ne := os.Readlink(path)
			info, ie := os.Stat(path)
			if e != nil || ne != nil || ie != nil || start != g.Starts[i] || ns != g.Namespace {
				return ErrBoundary
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || uint64(st.Dev) != g.NamespaceDev || st.Ino != g.NamespaceInode {
				return ErrBoundary
			}
		}
		return nil
	}
	if verify() != nil {
		return "", ErrBoundary
	}
	partial := Observation{at: time.Now().UTC(), garmPID: g.PIDs[0], processStart: g.Starts[0], namespace: g.Namespace, namespaceDev: g.NamespaceDev, namespaceIno: g.NamespaceInode}
	hash, e := observeStockEgressPolicyAt(ctx, c, partial, at)
	if e != nil || !digest.MatchString(hash) || verify() != nil {
		return "", ErrBoundary
	}
	return hash, nil
}
func observeGatewaySuccessor(ctx context.Context, p GatewaySuccessorPlan, s *Session, f *bootstrapFiles, j *pilotJournal, d *restartDocker) (gatewaySuccessorObservation, error) {
	var z gatewaySuccessorObservation
	if !p.valid() || !j.current() || !noEnableEffects(f) || !onlyExpectedAttempts(f, p.Original.Original.Enrollment) {
		return z, ErrBoundary
	}
	o, e := p.Original.measure(ctx, s, f)
	if e != nil {
		return z, ErrBoundary
	}
	o.JournalIdentity = j.identity
	if checkRecovery(f, o, p.Original.Relay) != nil {
		return z, ErrBoundary
	}
	x := s.enrollmentTransport(o.Generation.PassthroughGeneration, false, time.Time{})
	if p.Original.Original.inventory(ctx, x, o.Pair, 0) != nil || pilotHistoryEmpty(ctx, x) != nil || p.Original.Original.preflightTemplates(ctx, x) != nil {
		return z, ErrBoundary
	}
	r, h, e := gatewaySuccessorHistorical(f, p)
	if e != nil {
		return z, ErrBoundary
	}
	c, oldDef, full, e := inspectGatewayDefinition(ctx, d, p, r.Evidence.Definitions[1])
	if e != nil || c.State.Running || c.State.Pid != 0 || c.State.Paused || c.State.Restarting || c.State.Dead || c.State.Status != "created" {
		return z, ErrBoundary
	}
	firewall, e := observeRetainedStockFirewall(ctx, p.Original.Relay.Config, o.Generation)
	if e != nil {
		return z, ErrBoundary
	}
	intentRaw, _ := json.Marshal(r)
	return gatewaySuccessorObservation{Version: "managed-gateway-successor/v1", PlanSHA256: p.digest(), Original: o, Candidate: p.Candidate, CandidateDefinitionSHA256: initialDefinitionHash(c), OriginalDefinitionSHA256: oldDef, FullDefinitionSHA256: full, ExecutableSHA256: p.ExecutableSHA256, HistoricalReceiptSHA256: h, HistoricalIntentSHA256: hashBytes(intentRaw), StockOnlyFirewallSHA256: firewall}, nil
}

func verifyGatewaySuccessorReview(f *bootstrapFiles, o gatewaySuccessorObservation, at time.Time) (gatewaySuccessorReview, string, error) {
	var review gatewaySuccessorReview
	// The plan's abort fence is permanent across signed review renewal,
	// writer release and subsequent lock acquisition.
	if !digest.MatchString(o.PlanSHA256) {
		return review, "", ErrBoundary
	}
	if _, err := f.root.Lstat(gatewaySuccessorAbortName(o.PlanSHA256)); !os.IsNotExist(err) {
		return review, "", ErrBoundary
	}
	var initial initialControllerURLIntent
	read := func(name string, n int64) ([]byte, error) {
		b, _, e := providerFile(f.root, name, n, f.uid, false)
		return b, e
	}
	raw, e := read(successorPrefix+"review.json", 1<<20)
	sig, se := read(successorPrefix+"review.sig", ed25519.SignatureSize)
	pub, pe := read("controller-url-review-public.pem", 4096)
	w, we := read(successorPrefix+"writer.json", 1<<20)
	if e != nil || se != nil || pe != nil || we != nil || f.read("initial-controller-urls-intent.json", &initial) != nil || initial.ReviewSHA256 != o.Original.Initial {
		return review, "", ErrBoundary
	}
	block, rest := pem.Decode(pub)
	if block == nil || block.Type != "PUBLIC KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || hashBytes(block.Bytes) != initial.ReviewerSPKISHA256 {
		return review, "", ErrBoundary
	}
	parsed, e := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := parsed.(ed25519.PublicKey)
	if e != nil || !ok || !ed25519.Verify(key, raw, sig) || gatewayrpc.Decode(bytes.NewReader(raw), &review) != nil || review.Observation != o || review.IssuedAt.After(at) || !at.Before(review.ExpiresAt) || review.ExpiresAt.After(review.WriterObservedAt.Add(15*time.Minute)) {
		return review, "", ErrBoundary
	}
	a, e := checkPilotWriter(w, o.Original, review.IssuedAt)
	if e != nil || a.WriterSHA256 != review.WriterSHA256 || !a.WriterObservedAt.Equal(review.WriterObservedAt) || a.WriterAuditSequence != review.WriterAuditSequence {
		return review, "", ErrBoundary
	}
	if review.Exclusion != nil {
		lock, e := checkedGatewaySuccessorExclusion(w, o, initial.ReviewerSPKISHA256, review.IssuedAt, review.ExpiresAt)
		if e != nil || !reflect.DeepEqual(lock, review.Exclusion) || !verifyRetainedAbortHistory(f, w, key) || review.Custody != (gatewaySuccessorCustody{}) || !at.Before(lock.HeldUntil) {
			return review, "", ErrBoundary
		}
	} else if !legacySuccessorCustody(w, review) {
		return review, "", ErrBoundary
	}
	return review, hashBytes(raw), nil
}

// SignGatewaySuccessorReview is invoked only by the independent offline
// authority. The human must first verify the candidate artifact and live host
// observations; signing does not replace that review.
func SignGatewaySuccessorReview(key ed25519.PrivateKey, report, writer, custodyRaw []byte) ([]byte, []byte, error) {
	var o gatewaySuccessorObservation
	if len(key) != ed25519.PrivateKeySize || gatewayrpc.Decode(bytes.NewReader(report), &o) != nil || !validSuccessorObservation(o) {
		return nil, nil, ErrBoundary
	}
	now := time.Now().UTC()
	a, e := checkPilotWriter(writer, o.Original, now)
	if e != nil {
		return nil, nil, ErrBoundary
	}
	var custody gatewaySuccessorCustody
	expires := a.WriterObservedAt.Add(15 * time.Minute)
	if gatewayrpc.Decode(bytes.NewReader(custodyRaw), &custody) != nil || !custody.NoConcurrentWriterOperations || custody.WriterSHA256 != a.WriterSHA256 || custody.HeldUntil.Before(expires) {
		return nil, nil, ErrBoundary
	}
	review := gatewaySuccessorReview{Observation: o, WriterSHA256: a.WriterSHA256, WriterAuditSequence: a.WriterAuditSequence, Custody: custody, WriterObservedAt: a.WriterObservedAt, IssuedAt: now, ExpiresAt: expires}
	if !legacySuccessorCustody(writer, review) {
		return nil, nil, ErrBoundary
	}
	raw, e := json.Marshal(review)
	if e != nil {
		return nil, nil, ErrBoundary
	}
	return raw, ed25519.Sign(key, raw), nil
}

// performGatewaySteps is strictly one-shot. A pending marker is synced
// before a Docker effect; a lost response, failed readback or write error
// never retries an effect, even across process restarts.
func performGatewaySteps(ctx context.Context, f *bootstrapFiles, intent string, steps [2]restartStep, before func(int) error, effect func(context.Context, restartStep) error, after func(int) error) error {
	if !digest.MatchString(intent) || steps[0].Action != "stop" || steps[1].Action != "start" || !digest.MatchString(steps[0].Container) || !digest.MatchString(steps[1].Container) || steps[0].Container == steps[1].Container {
		return ErrBoundary
	}
	for i := range steps {
		for _, phase := range []string{"pending", "ack"} {
			if _, e := f.root.Lstat(successorPrefix + strconv.Itoa(i) + "-" + phase + ".json"); !os.IsNotExist(e) {
				return ErrBoundary
			}
		}
	}
	for i, step := range steps {
		if ctx.Err() != nil || before(i) != nil {
			return ErrBoundary
		}
		evt := gatewaySuccessorEffect{intent, step}
		if f.create(successorPrefix+strconv.Itoa(i)+"-pending.json", evt) != nil || effect(ctx, step) != nil || after(i) != nil || f.create(successorPrefix+strconv.Itoa(i)+"-ack.json", evt) != nil {
			return ErrBoundary
		}
	}
	return nil
}

// ReplaceGatewaySuccessor never starts stock, changes its data/configuration,
// alters egress, starts an owner, enables pools, or resumes admission. It
// permits only a one-shot stop of the original gateway followed by start of
// the exact independently approved candidate. Ambiguous effects are held.
func ReplaceGatewaySuccessor(ctx context.Context, p GatewaySuccessorPlan, inspect bool) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !p.valid() {
		return nil, ErrBoundary
	}
	spec := p.Original.Original.Enrollment.Boundary
	f, e := openBootstrapFiles(spec.AdminSecretDirectory, 0)
	if e != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	l, e := lockProviderTransition(f)
	if e != nil {
		return nil, ErrBoundary
	}
	defer l.Close()
	if _, e := f.root.Lstat(gatewaySuccessorAbortName(p.digest())); !os.IsNotExist(e) {
		return nil, ErrBoundary
	}
	for _, suffix := range []string{"intent.json", "0-pending.json", "0-ack.json", "1-pending.json", "1-ack.json", "complete.json", "recovery-complete.json"} {
		if _, e := f.root.Lstat(successorPrefix + suffix); !os.IsNotExist(e) {
			return nil, ErrBoundary
		}
	}
	s, e := OpenSession(ctx, spec)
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
	d, e := openRestartDocker(spec.DockerSocket)
	if e != nil {
		return nil, ErrBoundary
	}
	defer d.transport.CloseIdleConnections()
	o, e := observeGatewaySuccessor(ctx, p, s, f, j, d)
	if e != nil {
		return nil, ErrBoundary
	}
	if inspect {
		return json.Marshal(o)
	}
	review, pin, e := verifyGatewaySuccessorReview(f, o, time.Now().UTC())
	if e != nil {
		return nil, ErrBoundary
	}
	ctx, cancel := context.WithDeadline(ctx, review.ExpiresAt)
	defer cancel()
	if verifyEnrollmentApp(ctx, p.Original.Original.Enrollment) != nil {
		return nil, ErrBoundary
	}
	r, h, e := gatewaySuccessorHistorical(f, p)
	if e != nil || h != o.HistoricalReceiptSHA256 {
		return nil, ErrBoundary
	}
	next, e := observeGatewaySuccessor(ctx, p, s, f, j, d)
	if e != nil || next != o {
		return nil, ErrBoundary
	}
	if _, p2, e := verifyGatewaySuccessorReview(f, o, time.Now().UTC()); e != nil || p2 != pin {
		return nil, ErrBoundary
	}
	if f.create(successorPrefix+"intent.json", gatewaySuccessorReceipt{Plan: p, Observation: o, ReviewSHA256: pin}) != nil {
		return nil, ErrBoundary
	}
	intentBytes, _ := json.Marshal(gatewaySuccessorReceipt{Plan: p, Observation: o, ReviewSHA256: pin})
	intent := hashBytes(intentBytes)
	// During the transition the original stock and ingress must never change.
	stablePeers := func() error {
		if ctx.Err() != nil || !j.current() || !noEnableEffects(f) || initialGatewayAbsent(spec) != nil {
			return ErrBoundary
		}
		for _, i := range []int{0, 2} {
			id := []string{spec.GarmID, spec.ControllerID, spec.IngressID}[i]
			c, e := d.inspect(ctx, id)
			if e != nil || !c.State.Running || c.State.Pid != o.Original.Generation.PIDs[i] || !matchesEnrolledDefinition(c, r.Evidence.Definitions[i]) {
				return ErrBoundary
			}
			st, e := processStartTime(c.State.Pid)
			if e != nil || st != o.Original.Generation.Starts[i] {
				return ErrBoundary
			}
		}
		if hash, e := observeRetainedStockFirewall(ctx, p.Original.Relay.Config, o.Original.Generation); e != nil || hash != o.StockOnlyFirewallSHA256 {
			return ErrBoundary
		}
		if _, p2, e := verifyGatewaySuccessorReview(f, o, time.Now().UTC()); e != nil || p2 != pin {
			return ErrBoundary
		}
		return nil
	}
	oldStopped := func() bool {
		c, e := d.inspect(ctx, spec.ControllerID)
		return e == nil && !c.State.Running && c.State.Pid == 0 && !c.State.Paused && !c.State.Restarting && !c.State.Dead && matchesEnrolledDefinition(c, r.Evidence.Definitions[1])
	}
	beforeStep := func(i int) error {
		if stablePeers() != nil {
			return ErrBoundary
		}
		c, oldDef, full, e := inspectGatewayDefinition(ctx, d, p, r.Evidence.Definitions[1])
		if e != nil || c.State.Running || c.State.Pid != 0 || c.State.Status != "created" || initialDefinitionHash(c) != o.CandidateDefinitionSHA256 || oldDef != o.OriginalDefinitionSHA256 || full != o.FullDefinitionSHA256 {
			return ErrBoundary
		}
		if i == 0 {
			row, e := d.inspect(ctx, spec.ControllerID)
			if e != nil || !row.State.Running || row.State.Pid != o.Original.Generation.PIDs[1] {
				return ErrBoundary
			}
			start, e := processStartTime(row.State.Pid)
			if e != nil || start != o.Original.Generation.Starts[1] {
				return ErrBoundary
			}
		} else if !oldStopped() {
			return ErrBoundary
		}
		return nil
	}
	afterStep := func(i int) error {
		if stablePeers() != nil || !oldStopped() {
			return ErrBoundary
		}
		row, oldDef, full, e := inspectGatewayDefinition(ctx, d, p, r.Evidence.Definitions[1], o.FullDefinitionSHA256)
		if e != nil || row.State.Running != (i == 1) || (i == 0 && row.State.Pid != 0) || (i == 1 && row.State.Pid <= 1) ||
			initialDefinitionHash(row) != o.CandidateDefinitionSHA256 || oldDef != o.OriginalDefinitionSHA256 || full != o.FullDefinitionSHA256 {
			return ErrBoundary
		}
		return nil
	}
	if performGatewaySteps(ctx, f, intent, [2]restartStep{{Container: spec.ControllerID, Action: "stop"}, {Container: p.Candidate.ControllerID, Action: "start"}}, beforeStep, d.transition, afterStep) != nil {
		return nil, ErrBoundary
	}

	current, e := OpenSession(ctx, p.Candidate)
	if e != nil {
		return nil, ErrBoundary
	}
	defer current.Close()
	g, e := measuredControllerGeneration(ctx, current, o.Original.Generation.NetworkID)
	if e != nil || !sameRetainedStockAndIngress(o.Original.Generation, g) || current.Identity() != s.Identity() || gatewaySuccessorRunningExecutable(p.Candidate, g, p.ExecutableSHA256) != nil || retainedStockDB(ctx, r, g) != nil || stablePeers() != nil {
		return nil, ErrBoundary
	}
	candidate, oldDef, full, e := inspectGatewayDefinition(ctx, d, p, r.Evidence.Definitions[1], o.FullDefinitionSHA256)
	if e != nil || !oldStopped() || !candidate.State.Running || candidate.State.Pid != g.PIDs[1] || initialDefinitionHash(candidate) != o.CandidateDefinitionSHA256 || oldDef != o.OriginalDefinitionSHA256 || full != o.FullDefinitionSHA256 {
		return nil, ErrBoundary
	}
	x := current.enrollmentTransport(g.PassthroughGeneration, false, time.Time{})
	if p.Original.Original.inventory(ctx, x, o.Original.Pair, 0) != nil || pilotHistoryEmpty(ctx, x) != nil || p.Original.Original.preflightTemplates(ctx, x) != nil {
		return nil, ErrBoundary
	}
	completion := gatewaySuccessorReceipt{Plan: p, Observation: o, ReviewSHA256: pin, Generation: g, CompletedAt: time.Now().UTC()}
	if stablePeers() != nil || !oldStopped() || !completion.CompletedAt.Before(review.ExpiresAt) || f.create(successorPrefix+"complete.json", completion) != nil {
		return nil, ErrBoundary
	}
	return json.Marshal(map[string]string{"gateway_successor_sha256": completion.digest()})
}

func (p EnrolledControllerPlan) currentBoundary(f *bootstrapFiles) (Specification, error) {
	original := p.Original.Enrollment.Boundary
	if p.GatewaySuccessorSHA256 == "" {
		if p.GatewaySuccessorRestartFromSHA256 != "" || p.postTerminalPinned() {
			return Specification{}, ErrBoundary
		}
		// Once any successor attempt exists, the old route may not be reused,
		// even when an incomplete attempt never produced a running gateway.
		for _, suffix := range []string{"intent.json", "0-pending.json", "0-ack.json", "1-pending.json", "1-ack.json", "complete.json", "recovery-complete.json"} {
			if _, e := f.root.Lstat(successorPrefix + suffix); !os.IsNotExist(e) {
				return Specification{}, ErrBoundary
			}
		}
		return original, nil
	}
	r, e := p.readSuccessor(f)
	if e != nil || p.GatewaySuccessorRestartFromSHA256 != "" && p.GatewaySuccessorRestartFromSHA256 != r.Generation.PassthroughGeneration {
		return Specification{}, ErrBoundary
	}
	if p.postTerminalPinned() {
		if p.GatewaySuccessorRestartFromSHA256 == "" || !digest.MatchString(p.PostTerminalRenewalSHA256) {
			return Specification{}, ErrBoundary
		}
	} else if _, e := f.root.Lstat(postTerminalReceiptName); !os.IsNotExist(e) {
		return Specification{}, ErrBoundary
	}
	return r.Plan.Candidate, nil
}
func (p EnrolledControllerPlan) readSuccessor(f *bootstrapFiles) (gatewaySuccessorReceipt, error) {
	var intent gatewaySuccessorReceipt
	r, readErr := readGatewaySuccessorCompletion(f)
	if !digest.MatchString(p.GatewaySuccessorSHA256) || readErr != nil || r.digest() != p.GatewaySuccessorSHA256 || !r.Plan.valid() || r.Observation.PlanSHA256 != r.Plan.digest() || r.Observation.Candidate != r.Plan.Candidate || !reflect.DeepEqual(r.Plan.Original.Original, p.Original) || !reflect.DeepEqual(r.Plan.Original.PausedWriter, p.PausedWriter) || r.Plan.Original.LineageID != p.LineageID || r.Plan.Original.Journal != p.Journal || r.Plan.Original.JournalLineage != p.JournalLineage || r.CompletedAt.IsZero() || r.CompletedAt.After(time.Now().UTC()) || !sameRetainedStockAndIngress(r.Observation.Original.Generation, r.Generation) {
		return r, ErrBoundary
	}
	want := gatewaySuccessorReceipt{Plan: r.Plan, Observation: r.Observation, ReviewSHA256: r.ReviewSHA256}
	if f.read(successorPrefix+"intent.json", &intent) != nil || !reflect.DeepEqual(want, intent) {
		return r, ErrBoundary
	}
	b, _ := json.Marshal(want)
	ih := hashBytes(b)
	if r.RecoverySHA256 != "" {
		pending, pin, e := pendingGatewaySuccessor(f, r.Plan)
		if e != nil || pin != ih || !reflect.DeepEqual(pending, intent) {
			return r, ErrBoundary
		}
		review, sig, e := historicalGatewaySuccessorReview(f, intent)
		if e != nil {
			return r, ErrBoundary
		}
		var retained gatewaySuccessorRecoveryReview
		raw, _, e := providerFile(f.root, successorRecoveryPrefix+"review.json", 1<<20, f.uid, false)
		if e != nil || gatewayrpc.Decode(bytes.NewReader(raw), &retained) != nil {
			return r, ErrBoundary
		}
		o := retained.Observation
		if o.Version != successorRecoveryVersion || o.PlanSHA256 != r.Plan.digest() || o.IntentSHA256 != ih || o.OriginalReviewSHA256 != r.ReviewSHA256 || !reflect.DeepEqual(o.OriginalReview, review) || !bytes.Equal(o.OriginalReviewSignature, sig) || o.Generation != r.Generation {
			return r, ErrBoundary
		}
		if _, pin, e := verifyGatewaySuccessorRecovery(f, o, r.CompletedAt); e != nil || pin != r.RecoverySHA256 {
			return r, ErrBoundary
		}
	} else {
		for i, step := range []restartStep{{Container: r.Plan.Original.Original.Enrollment.Boundary.ControllerID, Action: "stop"}, {Container: r.Plan.Candidate.ControllerID, Action: "start"}} {
			for _, phase := range []string{"pending", "ack"} {
				var ev gatewaySuccessorEffect
				if f.read(successorPrefix+strconv.Itoa(i)+"-"+phase+".json", &ev) != nil || ev != (gatewaySuccessorEffect{ih, step}) {
					return r, ErrBoundary
				}
			}
		}
		if _, pin, e := verifyGatewaySuccessorReview(f, r.Observation, r.CompletedAt); e != nil || pin != r.ReviewSHA256 {
			return r, ErrBoundary
		}
	}

	journal, h, e := gatewaySuccessorHistorical(f, r.Plan)
	journalRaw, _ := json.Marshal(journal)
	if e != nil || h != r.Observation.HistoricalReceiptSHA256 || hashBytes(journalRaw) != r.Observation.HistoricalIntentSHA256 {
		return r, ErrBoundary
	}
	return r, nil
}
func (p EnrolledControllerPlan) verifySuccessorObservation(ctx context.Context, f *bootstrapFiles, o *enrolledObservation) error {
	r, e := p.readSuccessor(f)
	if e != nil || o == nil || !successorObservationMatches(p, r, *o) || !postTerminalHistoricalPeersAbsent(r.Generation, *o) || gatewaySuccessorRunningExecutable(r.Plan.Candidate, o.Generation, r.Plan.ExecutableSHA256) != nil {
		return ErrBoundary
	}
	d, e := openRestartDocker(r.Plan.Candidate.DockerSocket)
	if e != nil {
		return ErrBoundary
	}
	defer d.transport.CloseIdleConnections()
	journal, _, e := gatewaySuccessorHistorical(f, r.Plan)
	if e != nil {
		return ErrBoundary
	}
	restarted := p.GatewaySuccessorRestartFromSHA256 != ""
	oldPin := ""
	if restarted {
		oldPin = r.Observation.OriginalDefinitionSHA256
	}
	row, oldDef, full, e := inspectGatewayDefinitionMeasured(ctx, d, r.Plan, journal.Evidence.Definitions[1], oldPin, r.Observation.FullDefinitionSHA256)
	if e != nil || !row.State.Running || row.State.Pid != o.Generation.PIDs[1] || !successorDefinitionMatches(row, r.Observation.CandidateDefinitionSHA256, restarted) || oldDef != r.Observation.OriginalDefinitionSHA256 || full != r.Observation.FullDefinitionSHA256 {
		return ErrBoundary
	}
	old, e := d.inspect(ctx, r.Plan.Original.Original.Enrollment.Boundary.ControllerID)
	if e != nil || old.State.Running || old.State.Pid != 0 || old.State.Restarting || old.State.Paused || old.State.Dead {
		return ErrBoundary
	}
	if restarted {
		first, last, e := observeRestartLifecycle(ctx, f, d, r, o.Generation)
		if e != nil {
			return ErrBoundary
		}
		o.RestartFirstStartedAt, o.RestartLastStartedAt = first, last
		if p.postTerminalPinned() {
			native, e := postTerminalReceipt(f, p.PostTerminalRenewalSHA256)
			start, e2 := time.Parse(time.RFC3339Nano, first)
			if e != nil || e2 != nil || !native.Applied.Before(start) {
				return ErrBoundary
			}
		}
		if validateGatewayRestartHistory(f, *o, nil) != nil {
			return ErrBoundary
		}
	}
	return nil
}
