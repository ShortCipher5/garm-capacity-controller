package managedgarm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
)

// These private primitives establish a bounded pre-enrollment stock resource
// observation and a one-shot transition journal. They are not an operator
// command or permission to install files, start containers or enroll resources.
// The full first-time transition still needs a concrete sealed-file coordinator,
// a credential/endpoint absence check, and installed stock qualification.

// initialStockResourcesEmpty deliberately refuses an unknown, incomplete or
// malformed collection. ReadStockJobs' legacy array fallback is unsuitable for
// this proof: the exact stock version must expose all=true paginated history.
const initialJobsPath = "/api/v1/jobs?all=true&page=1&pageSize=100"
const initialScaleSetJobsPath = "/api/v1/scalesets/jobs?all=true&page=1&pageSize=100"

var initialStockCollections = []string{"/api/v1/repositories", "/api/v1/organizations", "/api/v1/enterprises", "/api/v1/pools", "/api/v1/instances", "/api/v1/scalesets", "/api/v1/forge-instances", "/api/v1/github/credentials", "/api/v1/gitea/credentials"}

func initialStockResourcesEmpty(get func(string) ([]byte, error)) error {
	// Stock exact public fdb779af3 SQL and controller sources produce empty
	// arrays for resource lists but nil slices (JSON null) for the two admin
	// credential collections. Allow null ONLY at those exact credential paths.
	for _, path := range initialStockCollections {
		raw, err := get(path)
		value := bytes.TrimSpace(raw)
		credentialPath := path == "/api/v1/github/credentials" || path == "/api/v1/gitea/credentials"
		if err != nil || (!bytes.Equal(value, []byte("[]")) && !(credentialPath && bytes.Equal(value, []byte("null")))) {
			return fmt.Errorf("initial stock collection unconfirmed: %s: %w", path, ErrBoundary)
		}
	}
	for _, path := range []string{initialJobsPath, initialScaleSetJobsPath} {
		raw, err := get(path)
		if err != nil || !initialJobPageEmpty(raw) {
			return fmt.Errorf("initial stock history unconfirmed: %s: %w", path, ErrBoundary)
		}
	}
	return nil
}
func initialJobPageEmpty(raw []byte) bool {
	var page struct {
		Total    *int              `json:"total_count"`
		Pages    *int              `json:"pages"`
		Current  *int              `json:"current_page"`
		Next     *int              `json:"next_page"`
		Previous *int              `json:"previous_page"`
		Results  []json.RawMessage `json:"results"`
	}
	// The canonical representation additionally refuses duplicated transport
	// fields, case aliases, unknown metadata and null results. Missing optional
	// prev/next is acceptable; they must not designate another page.
	fields := map[string]json.RawMessage{}
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return false
	}
	seen := map[string]bool{}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	first, err := decoder.Token()
	if err != nil || first != json.Delim('{') {
		return false
	}
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok || seen[key] {
			return false
		}
		switch key {
		case "total_count", "pages", "current_page", "next_page", "previous_page", "results":
		default:
			return false
		}
		seen[key] = true
		var discard json.RawMessage
		if decoder.Decode(&discard) != nil {
			return false
		}
	}
	if json.Unmarshal(raw, &page) != nil || page.Total == nil || page.Pages == nil || page.Current == nil || *page.Total != 0 || *page.Pages != 0 || *page.Current != 1 || page.Next != nil || page.Previous != nil || page.Results == nil || len(page.Results) != 0 {
		return false
	}
	return true
}

// initialStockZeroObservation is kept private and binds the exact process and
// immutable bootstrap lineage. It is not a complete proof of a fresh site:
// credential/endpoint absence and exclusive admin custody are independent.
// Callers may never construct it from an operator-provided JSON receipt.
type initialStockZeroObservation struct {
	StockID, ControllerUUID       string
	PID                           int
	ProcessStart                  uint64
	Namespace                     string
	ContainerPIDs                 [3]int
	ContainerStarts               [3]uint64
	BootID, PassthroughGeneration string
	NamespaceDev, NamespaceInode  uint64
}

func (s *Session) observeInitialStockResources(ctx context.Context) (initialStockZeroObservation, error) {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return initialStockZeroObservation{}, ErrBoundary
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" || s.record.GarmID != s.spec.GarmID || !stockUUID(s.record.ControllerID) || !s.spec.GuardedDirStagedGateway || !s.spec.RequireUnpublishedIngress || ctx == nil || ctx.Err() != nil {
		return initialStockZeroObservation{}, ErrBoundary
	}
	check := func() (Observation, error) {
		if initialGatewayAbsent(s.spec) != nil {
			return Observation{}, ErrBoundary
		}
		v, err := s.check(ctx)
		if err != nil {
			return Observation{}, err
		}
		root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", v.garmPID))
		if err != nil {
			return Observation{}, ErrBoundary
		}
		defer root.Close()
		running, err := os.Stat(fmt.Sprintf("/proc/%d/exe", v.garmPID))
		if err != nil || verifyDormantExecutable(root, StockGARM022AMD64SHA256, running) != nil {
			return Observation{}, ErrBoundary
		}
		return v, nil
	}
	before, err := check()
	if err != nil {
		return initialStockZeroObservation{}, err
	}
	err = initialStockResourcesEmpty(func(path string) ([]byte, error) {
		// Jobs use their exact, validated single-page metadata. Non-paginated
		// resource lists reject partial collection headers before decoding.
		return s.exchangeCollection(ctx, http.MethodGet, path, s.token, nil, path != initialJobsPath && path != initialScaleSetJobsPath)
	})
	if err != nil {
		return initialStockZeroObservation{}, err
	}
	after, err := check()
	if err != nil || before.garmPID != after.garmPID || before.processStart != after.processStart || before.namespace != after.namespace || before.namespaceDev != after.namespaceDev || before.namespaceIno != after.namespaceIno || before.containerPIDs != after.containerPIDs || before.containerStarts != after.containerStarts {
		return initialStockZeroObservation{}, ErrBoundary
	}
	boot, err := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if err != nil || !stockUUID(strings.TrimSpace(string(boot))) {
		return initialStockZeroObservation{}, ErrBoundary
	}
	generation, err := passthroughGeneration(after)
	if err != nil {
		return initialStockZeroObservation{}, ErrBoundary
	}
	return initialStockZeroObservation{StockID: s.spec.GarmID, ControllerUUID: s.record.ControllerID, PID: before.garmPID, ProcessStart: before.processStart, Namespace: before.namespace, ContainerPIDs: before.containerPIDs, ContainerStarts: before.containerStarts, BootID: strings.TrimSpace(string(boot)), PassthroughGeneration: generation, NamespaceDev: before.namespaceDev, NamespaceInode: before.namespaceIno}, nil
}

// initialProviderOperation describes a fixed six-operation restart plus file
// installation. It is a journal description, not a Docker or file effect.
// A pending operation cannot be retried, replaced or skipped by this API.
type initialProviderOperation struct {
	Kind      string
	Container string
}

func initialProviderOrder(s Specification) ([]initialProviderOperation, error) {
	order, err := managedRestartOrder(s)
	if err != nil || !s.RequireUnpublishedIngress || !s.GuardedDirStagedGateway {
		return nil, ErrBoundary
	}
	out := make([]initialProviderOperation, 0, 7)
	for i, step := range order {
		if i == 3 {
			out = append(out, initialProviderOperation{Kind: "install-sealed-provider-config"})
		}
		out = append(out, initialProviderOperation{Kind: step.Action, Container: step.Container})
	}
	return out, nil
}

type initialProviderJournal struct {
	Version    string
	Spec       Specification
	Stock      initialStockZeroObservation
	Operations []initialProviderOperation
	Completed  int
	Pending    bool
	Stage      *initialProviderStageBinding
	Evidence   *initialProviderEvidence `json:",omitempty"`
}

func newInitialProviderJournal(s Specification, stock initialStockZeroObservation) (initialProviderJournal, error) {
	order, err := initialProviderOrder(s)
	if err != nil || stock.StockID != s.GarmID || !stockUUID(stock.ControllerUUID) || stock.PID <= 0 || stock.ProcessStart == 0 || stock.Namespace == "" {
		return initialProviderJournal{}, ErrBoundary
	}
	return initialProviderJournal{Version: "managed-initial-provider-transition/v1", Spec: s, Stock: stock, Operations: order}, nil
}
func validInitialProviderJournal(r initialProviderJournal) bool {
	expected, err := newInitialProviderJournal(r.Spec, r.Stock)
	if r.Evidence != nil {
		expected.Version = providerTransitionV2
		if !r.Evidence.valid() {
			return false
		}
	}
	return err == nil && r.Version == expected.Version && reflect.DeepEqual(r.Operations, expected.Operations) && r.Completed >= 0 && r.Completed <= len(r.Operations) && (!r.Pending || r.Completed < len(r.Operations))
}
func initialProviderPending(r initialProviderJournal, op initialProviderOperation) (initialProviderJournal, error) {
	if !validInitialProviderJournal(r) || r.Pending || r.Completed == len(r.Operations) || r.Operations[r.Completed] != op {
		return initialProviderJournal{}, ErrBoundary
	}
	r.Pending = true
	return r, nil
}
func initialProviderConfirmed(r initialProviderJournal, op initialProviderOperation) (initialProviderJournal, error) {
	if !validInitialProviderJournal(r) || !r.Pending || r.Operations[r.Completed] != op {
		return initialProviderJournal{}, ErrBoundary
	}
	r.Pending = false
	r.Completed++
	return r, nil
}

// persistInitialProviderIntent creates the irreversible one-attempt boundary;
// an existing file, identical or not, blocks every second invocation. Separate
// each subsequent dispatch/confirmation event into its own exclusive file in
// the eventual concrete coordinator. This helper never performs an effect.
func persistInitialProviderIntent(files *bootstrapFiles, r initialProviderJournal) error {
	if r.Evidence == nil || files == nil || files.uid != 0 || os.Geteuid() != 0 || r.Stage == nil || len(r.Stage.Names) != 2 || validateSealedConfigSet(r.Stage.Sealed, r.Stage.Names) != nil {
		return ErrBoundary
	}
	raw, err := json.Marshal(r)
	if err != nil || len(raw) > 16384 {
		return ErrBoundary
	}
	return persistInitialProviderBoundFiles(files, r)
}

// The private file protocol also has a non-root fixture boundary. Only the
// root-gated wrapper above is used by the concrete coordinator seam.
func persistInitialProviderBoundFiles(files *bootstrapFiles, r initialProviderJournal) error {
	if files == nil || files.root.Name() != r.Spec.AdminSecretDirectory || !validInitialProviderJournal(r) || r.Completed != 0 || r.Pending {
		return ErrBoundary
	}
	if verifyProviderBootstrap(files, r) != nil {
		return ErrBoundary
	}
	return files.create("initial-provider-transition-intent.json", r)
}
func verifyProviderBootstrap(files *bootstrapFiles, r initialProviderJournal) error {
	var actual bootstrapRecord
	var attempted bootstrapAttempt
	var c credential
	if files.read("bootstrap-user.json", &c) != nil || !validBootstrapCredential(c) {
		return ErrBoundary
	}
	if files.read("bootstrap-record.json", &actual) != nil || files.read("bootstrap-attempt.json", &attempted) != nil || actual.bootstrapAttempt != attempted || attempted.Version != "managed-garm-bootstrap/v1" || attempted.CredentialDigest != credentialHash(c) || actual.GarmID != r.Stock.StockID || actual.ControllerID != r.Stock.ControllerUUID {
		return ErrBoundary
	}
	return nil
}

// initialProviderJournalEvent binds every protected pending and confirmed file
// to the original immutable intent. This is distinct from the later activation
// and loaded configuration evidence.
type initialProviderJournalEvent struct {
	Intent    string
	Index     int
	Operation initialProviderOperation
	PID       int    `json:",omitempty"`
	Start     uint64 `json:",omitempty"`
}

// Only internal fixed labels reach the CLI. Never wrap a transport, file,
// Docker or stock error containing untrusted data.
type providerDiagnostic struct {
	step             int
	phase, predicate string
}

func (d providerDiagnostic) Error() string {
	return fmt.Sprintf("initial-provider step=%d phase=%s predicate=%s", d.step, d.phase, d.predicate)
}
func (d providerDiagnostic) Unwrap() error { return ErrBoundary }
func providerFailure(step int, phase, predicate string) error {
	return providerDiagnostic{step, phase, predicate}
}
func providerPhase(step int, phase string, err error) error {
	var d providerDiagnostic
	if errors.As(err, &d) {
		return providerFailure(step, phase, d.predicate)
	}
	return providerFailure(step, phase, "boundary")
}
func InitialProviderDiagnostic(err error) string {
	var d providerDiagnostic
	if errors.As(err, &d) {
		return d.Error()
	}
	return ""
}

func executeInitialProviderFileProtocol(ctx context.Context, files *bootstrapFiles, r initialProviderJournal, check func(context.Context, initialProviderOperation) error, effect func(context.Context, initialProviderOperation) error, intentWrite func(*bootstrapFiles, initialProviderJournal) error) error {
	if ctx == nil || ctx.Err() != nil || check == nil || effect == nil || intentWrite == nil {
		return ErrBoundary
	}
	if intentWrite(files, r) != nil {
		return providerFailure(0, "intent", "exclusive-write")
	}
	return runInitialProviderSuffix(ctx, files, r, 0, nil, check, effect)
}

// Always hash the original, unadvanced intent. The cursor is reconstructed
// only from a verified confirmed prefix, never from current Docker state.
func runInitialProviderSuffix(ctx context.Context, files *bootstrapFiles, r initialProviderJournal, start int, tracking *initialRuntimeTracking, check, effect func(context.Context, initialProviderOperation) error) error {
	raw, err := json.Marshal(r)
	if err != nil || !validInitialProviderJournal(r) || r.Completed != 0 || r.Pending || start < 0 || start > len(r.Operations) || (r.Evidence != nil && tracking == nil) {
		return providerFailure(start, "intent", "invalid")
	}
	intent := hashBytes(raw)
	r.Completed = start
	for _, op := range r.Operations[start:] {
		index := r.Completed
		if ctx.Err() != nil {
			return providerFailure(index, "precheck", "context")
		}
		if err := check(ctx, op); err != nil {
			return providerPhase(index, "precheck", err)
		}
		pending, err := initialProviderPending(r, op)
		if err != nil || ctx.Err() != nil {
			return providerFailure(index, "pending", "cursor-or-context")
		}
		event := initialProviderJournalEvent{Intent: intent, Index: index, Operation: op}
		if files.create(providerEventPath(index, "pending"), event) != nil {
			return providerFailure(index, "pending", "exclusive-write")
		}
		if ctx.Err() != nil {
			return providerFailure(index, "dispatch", "context")
		}
		if err := effect(ctx, op); err != nil {
			var d providerDiagnostic
			if errors.As(err, &d) {
				return d
			}
			return providerFailure(index, "dispatch", "effect")
		}
		confirmed, err := initialProviderConfirmed(pending, op)
		if err != nil {
			return providerFailure(index, "confirmation", "cursor")
		}
		if r.Evidence != nil && index >= 4 {
			event.PID, event.Start = tracking.FreshPIDs[index-4], tracking.FreshStarts[index-4]
			if event.PID <= 1 || event.Start == 0 {
				return providerFailure(index, "confirmation", "generation")
			}
		}
		if files.create(providerEventPath(index, "confirmed"), event) != nil {
			return providerFailure(index, "confirmation", "exclusive-write")
		}
		r = confirmed
	}
	if r.Pending || r.Completed != len(r.Operations) {
		return providerFailure(r.Completed, "effects", "cursor")
	}
	if files.create("initial-provider-transition-effects-returned.json", intent) != nil {
		return providerFailure(r.Completed, "effects", "exclusive-write")
	}
	return nil
}

func providerEventPath(i int, kind string) string {
	return fmt.Sprintf("initial-provider-transition-%d-%s.json", i, kind)
}

// InspectInitialStock is a read-only root gate for a private staged deployment.
// It does not read or disclose any credentials and cannot change stock state.
// It deliberately reports only fixed safe route labels if a stock response
// fails; a successful call is an observation, never an activation grant.
func InspectInitialStock(ctx context.Context, spec Specification) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !spec.RequireUnpublishedIngress || !spec.GuardedDirStagedGateway {
		return ErrBoundary
	}
	s, err := OpenSession(ctx, spec)
	if err != nil {
		return ErrBoundary
	}
	defer s.Close()
	_, err = s.observeInitialStockResources(ctx)
	return err
}
func initialGatewayAbsent(spec Specification) error {
	parent := filepath.Dir(spec.AdminSecretDirectory)
	if rootControlledAncestors(parent) != nil {
		return ErrBoundary
	}
	info, err := os.Lstat(parent)
	if err != nil || !privateDeploymentParent(info) {
		return ErrBoundary
	}
	dir := filepath.Join(parent, "controller-config")
	info, err = os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return ErrBoundary
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 65532 {
		return ErrBoundary
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return ErrBoundary
	}
	defer root.Close()
	if _, err := root.Lstat("gateway.json"); !os.IsNotExist(err) {
		return ErrBoundary
	}
	return nil
}
