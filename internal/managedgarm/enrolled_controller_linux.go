package managedgarm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"time"
)

// EnrolledControllerPlan deliberately embeds the unchanged, original plan.
// The listener and writer lineage are independently reviewed for each phase.
type EnrolledControllerPlan struct {
	Journal, JournalLineage           string
	Original                          PoolEnrollment
	Relay                             StockEgressBinding
	LineageID                         string
	TransitionSHA256                  string `json:",omitempty"`
	Enable                            bool
	PausedWriter                      *PausedPilotWriterBinding `json:",omitempty"`
	GatewaySuccessorSHA256            string                    `json:",omitempty"`
	GatewaySuccessorRestartFromSHA256 string                    `json:",omitempty"`
	PostTerminalRenewalSHA256         string                    `json:",omitempty"`
	WriterOnlyRoutes                  bool                      `json:",omitempty"`
}

type enrolledObservation struct {
	Generation                                                initialControllerURLGeneration `json:"generation"`
	Initial                                                   string                         `json:"initial_review_sha256"`
	JournalIdentity                                           string
	Pair                                                      poolPair
	LineageID, PlanSHA256                                     string
	RelayGeneration, RelayListener                            string
	RelayBinarySHA256, GatewayConfigSHA256                    string
	TransitionSHA256                                          string
	Enable                                                    bool
	PausedWriterSHA256                                        string `json:",omitempty"`
	PausedWriterBinding                                       string `json:",omitempty"`
	GatewaySuccessorSHA256                                    string `json:",omitempty"`
	GatewaySuccessorRestartFromSHA256                         string `json:",omitempty"`
	RestartFirstStartedAt, RestartLastStartedAt               string `json:",omitempty"`
	PostTerminalRenewalSHA256                                 string `json:",omitempty"`
	EffectivePausedWriterSHA256, EffectivePausedWriterBinding string `json:",omitempty"`
	WriterOnlyRoutes                                          bool   `json:",omitempty"`
}

func freshSuccessor(old initialStockZeroObservation, g initialControllerURLGeneration) bool {
	return freshSuccessorMode(old, g, false)
}

func freshSuccessorMode(old initialStockZeroObservation, g initialControllerURLGeneration, recycled bool) bool {
	if g.ControllerUUID != old.ControllerUUID || g.StockID != old.StockID || g.PassthroughGeneration == old.PassthroughGeneration || !digest.MatchString(g.PassthroughGeneration) || !stockUUID(g.BootID) || g.NamespaceInode == 0 || g.Namespace == "" {
		return false
	}
	sameBoot := g.BootID == old.BootID
	if !recycled && sameBoot && g.NamespaceDev == old.NamespaceDev && g.NamespaceInode == old.NamespaceInode {
		return false
	}
	for i, pid := range g.PIDs {
		if pid <= 1 || g.Starts[i] == 0 || sameBoot && g.Starts[i] <= old.ContainerStarts[i] {
			return false
		}
	}
	return true
}

// The post-terminal path must still supersede the original stock-generation
// commitment. Only a same-boot live observation may accept a reused nsfs
// number, and it must prove each original process epoch absent.
func freshPostTerminalInitialSuccessor(old initialStockZeroObservation, g initialControllerURLGeneration, readStart func(int) (uint64, error)) bool {
	if old.BootID != g.BootID || !freshSuccessorMode(old, g, true) {
		return false
	}
	latest := max(old.ContainerStarts[0], old.ContainerStarts[1], old.ContainerStarts[2])
	if g.PIDs[0] == g.PIDs[1] || g.PIDs[0] == g.PIDs[2] || g.PIDs[1] == g.PIDs[2] ||
		g.Starts[0] <= latest || g.Starts[1] <= latest || g.Starts[2] <= latest {
		return false
	}
	historical := initialControllerURLGeneration{PIDs: old.ContainerPIDs, Starts: old.ContainerStarts}
	return historicalPeerGenerationsAbsent(historical, readStart)
}

// Recompute the historical commitment with its original (empty) counts ONLY
// after proving the exact enrolled table cardinalities in the live WAL snapshot.
// The DB inode, immutable controller fields and original config inodes are
// measured, never taken from the successor plan.
func retainedStockDB(ctx context.Context, r initialProviderJournal, g initialControllerURLGeneration) error {
	parent := filepath.Dir(r.Spec.AdminSecretDirectory)
	base := filepath.Join(parent, initialStageName)
	_, d, err := initialReadBase(base)
	if err != nil || d != r.Stage.BaseDigest {
		return ErrBoundary
	}
	config := map[string]initialStockFileIdentity{}
	for _, name := range []string{"garm.toml", "api-cert.pem", "api-key.pem"} {
		_, id, err := initialStockFileInfo(filepath.Join(base, name))
		if err != nil {
			return ErrBoundary
		}
		config[name] = id
	}
	path := filepath.Join(parent, "garm-state", "garm.db")
	info, id, err := initialStockFileInfo(path)
	if err != nil {
		return ErrBoundary
	}
	mounted := func() bool {
		guest, other, err := initialStockFileInfo(fmt.Sprintf("/proc/%d/root/var/lib/garm/garm.db", g.PIDs[0]))
		return err == nil && id == other && os.SameFile(info, guest) && initialStockOpenDB(g.PIDs[0], info) == nil
	}
	if !mounted() {
		return ErrBoundary
	}
	_, urls, invariant, err := readStockCounts(ctx, path, g.ControllerUUID, map[string]int64{"repositories": 2, "pools": 2, "github_credentials": 1})
	latest, _, statErr := initialStockFileInfo(path)
	if err != nil || statErr != nil || !os.SameFile(info, latest) || !mounted() {
		return ErrBoundary
	}
	historical := map[string]int64{}
	for _, table := range initialFreshStockTables {
		historical[table] = 0
	}
	proof := initialFreshStockProof{Version: initialFreshStockProofVersion, Generation: providerOriginalGeneration(r), StockDatabase: id, ControllerUUID: g.ControllerUUID, Counts: historical, ProviderEmptyBaseSHA256: d, StockConfiguration: config, ControllerURLState: urls, ControllerInvariant: invariant}
	h, err := initialFreshProofDigest(proof)
	if err != nil || h != r.Evidence.StockProofSHA256 {
		return ErrBoundary
	}
	return nil
}

// Docker can materialize absent DNS arrays as empty arrays after a daemon
// restart. Match the retained original hash without changing that commitment:
// only the JSON representation of a zero-length DNS field may differ. All
// nonempty DNS values (including order) and other definition fields remain
// exact. This compatibility check is specific to enrolled successor recovery.
func matchesEnrolledDefinition(row container, want string) bool {
	if !digest.MatchString(want) {
		return false
	}
variant:
	for mask := 0; mask < 8; mask++ {
		c := row
		for i, field := range []*[]string{&c.HostConfig.Dns, &c.HostConfig.DnsSearch, &c.HostConfig.DnsOptions} {
			if mask&(1<<i) == 0 {
				continue
			}
			if len(*field) != 0 {
				continue variant
			}
			if *field == nil {
				*field = []string{}
			} else {
				*field = nil
			}
		}
		// Mask zero checks the exact original definition first.
		if initialDefinitionHash(c) == want {
			return true
		}
	}
	return false
}

func (p EnrolledControllerPlan) measure(ctx context.Context, s *Session, f *bootstrapFiles) (enrolledObservation, error) {
	var zero enrolledObservation
	e := p.Original.Enrollment
	b, err := p.Original.bind(f)
	if err != nil || !digest.MatchString(p.LineageID) || s.ControllerID() != e.ControllerID {
		return zero, ErrBoundary
	}
	pair, err := disabledPair(f, b)
	if err != nil {
		return zero, ErrBoundary
	}
	receipt, err := readInitialProviderTransitionEvidence(f, e.Boundary)
	var r initialProviderJournal
	if err != nil || f.read("initial-provider-transition-intent.json", &r) != nil || r.Evidence == nil || r.Stage == nil || r.Spec != e.Boundary || verifyProviderBootstrap(f, r) != nil || !reflect.DeepEqual(*r.Stage, receipt.Stage) || receipt.Stock.PassthroughGeneration != e.Generation || receipt.Stock.ControllerUUID != e.ControllerID {
		return zero, ErrBoundary
	}
	stage := receipt.Stage
	c := p.Relay.Config
	if !p.Enable && p.TransitionSHA256 != "" || c.Boundary != s.spec || c.NetworkID != stage.InternalNetworkID || c.Listen != stage.ApprovedStockProxy || !digest.MatchString(p.Relay.ExpectedListener) || !p.Enable && initialGatewayAbsent(s.spec) != nil {
		return zero, ErrBoundary
	}
	intent, g, err := commissionedControllerGeneration(f, e.Boundary, false, func(network string) (initialControllerURLGeneration, error) {
		if network != c.NetworkID {
			return initialControllerURLGeneration{}, ErrBoundary
		}
		return measuredControllerGeneration(ctx, s, network)
	}, func() (initialControllerURLState, error) { return initialControllerURLRead(ctx, s) })
	fresh := freshSuccessor(receipt.Stock, g)
	if p.postTerminalPinned() {
		fresh = freshPostTerminalInitialSuccessor(receipt.Stock, g, processStartTime)
	}
	if err != nil || !fresh || intent.Review.Generation != providerOriginalGeneration(r) || r.Evidence.ReviewSHA256 != intent.ReviewSHA256 || r.Evidence.ReviewerSPKISHA256 != intent.ReviewerSPKISHA256 {
		return zero, ErrBoundary
	}
	listener, err := ObserveStockEgressListener(ctx, p.Relay)
	if err != nil || listener != p.Relay.ExpectedListener {
		return zero, ErrBoundary
	}
	daemon, err := openRestartDocker(s.spec.DockerSocket)
	if err != nil {
		return zero, ErrBoundary
	}
	defer daemon.transport.CloseIdleConnections()
	for i, id := range []string{s.spec.GarmID, s.spec.ControllerID, s.spec.IngressID} {
		row, err := daemon.inspect(ctx, id)
		if err != nil || !(s.spec != e.Boundary && i == 1 && matchesCurrentEnrolledDefinition(row, i, e.Boundary, r.Evidence.Definitions[i]) || matchesEnrolledDefinition(row, r.Evidence.Definitions[i])) || row.State.Pid != g.PIDs[i] {
			return zero, ErrBoundary
		}
	}
	activeSeals := stage.Sealed
	var renewal PausedPilotWriterBinding
	if p.postTerminalPinned() {
		renewal, err = verifyPostTerminalStock(f, p, time.Now().UTC())
		if err != nil {
			return zero, ErrBoundary
		}
	}
	mounted, err := measureSealedDirectory(fmt.Sprintf("/proc/%d/root/etc/garm", g.PIDs[0]))
	if err != nil || !reflect.DeepEqual(mounted, activeSeals) || validateSealedConfigSet(activeSeals, stage.Names) != nil {
		return zero, ErrBoundary
	}
	live, err := measureStockConfiguration(s.spec)
	if err != nil || !reflect.DeepEqual(live, activeSeals) || verifyProviderExecutableAtPID(g.PIDs[0], stage.BridgeSHA256) != nil || retainedStockDB(ctx, r, g) != nil {
		return zero, ErrBoundary
	}
	var gatewayDigest string
	if p.Enable {
		root, err := os.OpenRoot(filepath.Join(filepath.Dir(s.spec.AdminSecretDirectory), "controller-config"))
		if err != nil {
			return zero, ErrBoundary
		}
		defer root.Close()
		gateway, _, err := providerFile(root, "gateway.json", 1<<20, 65532, false)
		if err != nil {
			return zero, ErrBoundary
		}
		if verifyReviewedHeldGatewayInstallation(f, p, root, gateway) != nil {
			return zero, ErrBoundary
		}
		gatewayDigest = hashBytes(gateway)
	}
	pausedDigest, pausedBinding := "", ""
	if p.PausedWriter != nil {
		pausedDigest, err = p.PausedWriter.validate(pair, p.LineageID)
		if err != nil {
			return zero, ErrBoundary
		}
		for i, pool := range p.Original.Pools {
			if p.PausedWriter.RepositoryNumericIDs[i] != pool.RepositoryID || p.PausedWriter.ProviderNames[i] != pool.ProviderName || p.PausedWriter.ProviderClientLeaves[i] != stage.RoleLeafPins[pool.ProviderName+"-stock"] {
				return zero, ErrBoundary
			}
		}
		b, _ := json.Marshal(p.PausedWriter)
		pausedBinding = string(b)
	}
	if p.WriterOnlyRoutes && (!p.Enable || p.PausedWriter == nil || p.GatewaySuccessorSHA256 == "") {
		return zero, ErrBoundary
	}
	effectivePin, effectiveBinding := "", ""
	if p.postTerminalPinned() {
		current := renewal
		effectivePin, err = current.validate(pair, p.LineageID)
		if err != nil {
			return zero, ErrBoundary
		}
		b, _ := json.Marshal(current)
		effectiveBinding = string(b)
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return zero, ErrBoundary
	}
	return enrolledObservation{
		RelayGeneration: c.ExpectedGeneration, RelayListener: listener, RelayBinarySHA256: p.Relay.RelayExecutableSHA256,
		GatewayConfigSHA256: gatewayDigest, TransitionSHA256: p.TransitionSHA256,
		Generation: g, Initial: intent.ReviewSHA256, Pair: pair, LineageID: p.LineageID, PlanSHA256: hashBytes(raw), Enable: p.Enable, PausedWriterSHA256: pausedDigest, PausedWriterBinding: pausedBinding, GatewaySuccessorSHA256: p.GatewaySuccessorSHA256, GatewaySuccessorRestartFromSHA256: p.GatewaySuccessorRestartFromSHA256, PostTerminalRenewalSHA256: p.PostTerminalRenewalSHA256, EffectivePausedWriterSHA256: effectivePin, EffectivePausedWriterBinding: effectiveBinding, WriterOnlyRoutes: p.WriterOnlyRoutes,
	}, nil
}

func pilotHistoryEmpty(ctx context.Context, x enrollmentExchange) error {
	for _, path := range []string{initialJobsPath, initialScaleSetJobsPath} {
		raw, err := x(ctx, http.MethodGet, path, nil, false)
		if err != nil || !initialJobPageEmpty(raw) {
			return ErrBoundary
		}
	}
	for _, path := range []string{"organizations", "enterprises", "forge-instances", "gitea/credentials"} {
		raw, err := x(ctx, http.MethodGet, "/api/v1/"+path, nil, true)
		if err != nil || !(bytes.Equal(bytes.TrimSpace(raw), []byte("[]")) || path == "gitea/credentials" && bytes.Equal(bytes.TrimSpace(raw), []byte("null"))) {
			return ErrBoundary
		}
	}
	return nil
}

// Reject a foreign or interrupted enrollment even when the stock API did
// not retain an object. An empty list cannot resolve a missing response.
func onlyExpectedAttempts(f *bootstrapFiles, e RepositoryEnrollment) bool {
	allowed := map[string]bool{"native-pools-disabled-attempt.json": true}
	credential, _ := credentialEnrollmentPaths(e)
	allowed[credential] = true
	for _, r := range e.Repositories {
		a, _ := enrollmentPaths(e, r)
		allowed[a] = true
	}
	dir, err := f.root.Open(".")
	if err != nil {
		return false
	}
	defer dir.Close()
	names, err := dir.Readdirnames(1025)
	if err != nil || len(names) > 1024 {
		return false
	}
	for _, name := range names {
		if strings.HasPrefix(name, "controlled-restart-") || strings.HasPrefix(name, "native-") && strings.HasSuffix(name, "-attempt.json") && !allowed[name] {
			return false
		}
	}
	return true
}

func noEnableEffects(f *bootstrapFiles) bool {
	if _, err := f.root.Lstat("controlled-restart-intent.json"); !os.IsNotExist(err) {
		return false
	}
	for _, suffix := range []string{"attempt", "0-ack", "1-ack", "complete", "review"} {
		if _, err := f.root.Lstat("native-pools-enable-" + suffix + ".json"); !os.IsNotExist(err) {
			return false
		}
	}
	return true
}

type recoveryCompletion struct {
	IntentSHA256, ReviewSHA256 string
}

func (r recoveryRecord) digest() string {
	raw, _ := json.Marshal(r)
	return hashBytes(raw)
}

type recoveryRecord struct {
	Observation enrolledObservation
	Relay       StockEgressBinding
}

func (o enrolledObservation) prefix() string {
	return "native-continuation-" + o.Generation.PassthroughGeneration
}

func checkRecovery(f *bootstrapFiles, o enrolledObservation, relay StockEgressBinding) error {
	if !noEnableEffects(f) {
		return ErrBoundary
	}
	return checkRelayTransition(f, o, relay)
}

func checkRelayTransition(f *bootstrapFiles, o enrolledObservation, relay StockEgressBinding) error {
	c := relay.Config
	if !o.Enable {
		if c.WriterEndpoint != "" || c.OwnerAEndpoint != "" || c.OwnerBEndpoint != "" || c.IngressPeer != "" || stockEgressClaimAbsent(f.root.Name(), c.ExpectedGeneration) != nil {
			return ErrBoundary
		}
		return nil
	}
	var old recoveryRecord
	var complete recoveryCompletion
	if f.read(o.prefix()+"-intent.json", &old) != nil || f.read(o.prefix()+"-complete.json", &complete) != nil || complete.IntentSHA256 != old.digest() || !digest.MatchString(complete.ReviewSHA256) || old.Observation.Enable || old.Observation.JournalIdentity != o.JournalIdentity || old.Observation.Pair != o.Pair || old.Observation.Generation != o.Generation || old.Observation.Initial != o.Initial || old.Observation.LineageID != o.LineageID || old.Observation.PausedWriterSHA256 != o.PausedWriterSHA256 || old.Observation.GatewaySuccessorSHA256 != o.GatewaySuccessorSHA256 || old.Observation.GatewaySuccessorRestartFromSHA256 != o.GatewaySuccessorRestartFromSHA256 || old.Observation.RestartFirstStartedAt != o.RestartFirstStartedAt || old.Observation.RestartLastStartedAt != o.RestartLastStartedAt || !samePostTerminalObservation(old.Observation, o) || old.Relay.RelayExecutableSHA256 != relay.RelayExecutableSHA256 {
		return ErrBoundary
	}
	if c.IngressPeer == "" || c.WriterEndpoint == "" || (o.WriterOnlyRoutes && (c.OwnerAEndpoint != "" || c.OwnerBEndpoint != "")) || (!o.WriterOnlyRoutes && (c.OwnerAEndpoint == "" || c.OwnerBEndpoint == "")) {
		return ErrBoundary
	}
	c.ExpectedGeneration = ""
	transition := StockEgressPolicyTransition{Old: old.Relay, New: c}
	if transition.validate() != nil {
		return ErrBoundary
	}
	claim, _, err := providerFile(f.root, "stock-egress-transition-"+old.Relay.Config.ExpectedGeneration, 65, f.uid, false)
	if err != nil || len(claim) != 65 || claim[64] != '\n' || !digest.MatchString(o.TransitionSHA256) || string(claim[:64]) != o.TransitionSHA256 {
		return ErrBoundary
	}
	return nil
}

// Recovery performs no stock writes. A crash after the synced intent can
// finish only the identical observation, under a still valid review. A crash
// in the enable phase cannot retry either PUT.
func commitRecovery(f *bootstrapFiles, r recoveryRecord, review string, check func() error) error {
	name := r.Observation.prefix()
	var previous recoveryRecord
	if !noEnableEffects(f) || !digest.MatchString(review) || check() != nil {
		return ErrBoundary
	}
	if _, err := f.root.Lstat(name + "-complete.json"); !os.IsNotExist(err) {
		return ErrBoundary
	}
	if _, err := f.root.Lstat(name + "-intent.json"); os.IsNotExist(err) {
		if f.create(name+"-intent.json", r) != nil {
			return ErrBoundary
		}
	}
	if f.read(name+"-intent.json", &previous) != nil || previous != r || check() != nil || !noEnableEffects(f) {
		return ErrBoundary
	}
	return f.create(name+"-complete.json", recoveryCompletion{r.digest(), review})
}

func ContinueEnrolledController(ctx context.Context, p EnrolledControllerPlan, inspect bool) ([]byte, error) {
	e := p.Original.Enrollment
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !e.valid() || !e.Boundary.GuardedDirStagedGateway {
		return nil, ErrBoundary
	}
	f, err := openBootstrapFiles(e.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return nil, ErrBoundary
	}
	defer f.root.Close()
	lock, err := lockProviderTransition(f)
	if err != nil {
		return nil, ErrBoundary
	}
	defer lock.Close()
	spec, err := p.currentBoundary(f)
	if err != nil {
		return nil, ErrBoundary
	}
	s, err := OpenSession(ctx, spec)
	if err != nil {
		return nil, ErrBoundary
	}
	defer s.Close()
	if ValidateSupervisorFilePath(p.Journal) != nil {
		return nil, ErrBoundary
	}
	journal, err := lockPilotJournal(ctx, p.Journal, p.JournalLineage, s.Identity())
	if err != nil {
		return nil, ErrBoundary
	}
	defer journal.close()
	measure := func() (enrolledObservation, error) {
		observation, err := p.measure(ctx, s, f)
		if err != nil || !journal.current() {
			return enrolledObservation{}, ErrBoundary
		}
		observation.JournalIdentity = journal.identity
		if p.GatewaySuccessorSHA256 != "" && p.verifySuccessorObservation(ctx, f, &observation) != nil {
			return enrolledObservation{}, ErrBoundary
		}
		if p.WriterOnlyRoutes && verifyWriterOnlyGateway(s.spec, p, observation) != nil {
			return enrolledObservation{}, ErrBoundary
		}
		return observation, nil
	}
	o, err := measure()
	if err != nil || !onlyExpectedAttempts(f, e) || checkRecovery(f, o, p.Relay) != nil {
		return nil, ErrBoundary
	}
	x := s.enrollmentTransport(o.Generation.PassthroughGeneration, false, time.Time{})
	stable := func() error {
		now, err := measure()
		if err != nil || now != o || checkRelayTransition(f, o, p.Relay) != nil || ctx.Err() != nil || pilotHistoryEmpty(ctx, x) != nil || p.Original.preflightTemplates(ctx, x) != nil {
			return ErrBoundary
		}
		return nil
	}
	if p.Original.inventory(ctx, x, o.Pair, 0) != nil || stable() != nil {
		return nil, ErrBoundary
	}
	if inspect {
		return json.Marshal(o)
	}
	approval, deadline, err := enrolledApproval(f, o)
	if err != nil {
		return nil, ErrBoundary
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	check := func() error {
		if stable() != nil {
			return ErrBoundary
		}
		pin, end, err := enrolledApproval(f, o)
		if err != nil || pin != approval || !end.Equal(deadline) || ctx.Err() != nil {
			return ErrBoundary
		}
		return nil
	}
	if !p.Enable {
		if verifyEnrollmentApp(ctx, e) != nil {
			return nil, ErrBoundary
		}
		return nil, commitRecovery(f, recoveryRecord{o, p.Relay}, approval, func() error {
			if p.Original.inventory(ctx, x, o.Pair, 0) != nil || !onlyExpectedAttempts(f, e) || checkRecovery(f, o, p.Relay) != nil {
				return ErrBoundary
			}
			return check()
		})
	}
	if check() != nil || !onlyExpectedAttempts(f, e) || checkRecovery(f, o, p.Relay) != nil {
		return nil, ErrBoundary
	}
	first := true
	guarded := func(ctx context.Context, method, path string, body any, collection bool) ([]byte, error) {
		if method != http.MethodGet && (method != http.MethodPut || check() != nil) {
			return nil, ErrBoundary
		}
		if method == http.MethodPut && first {
			if f.create("native-pools-enable-review.json", approval) != nil {
				return nil, ErrBoundary
			}
			first = false
		}
		return x(ctx, method, path, body, collection)
	}
	_, err = p.Original.run(ctx, f, guarded, func(ctx context.Context, e RepositoryEnrollment) error {
		if verifyEnrollmentApp(ctx, e) != nil {
			return ErrBoundary
		}
		return check()
	}, true)
	return nil, err
}
