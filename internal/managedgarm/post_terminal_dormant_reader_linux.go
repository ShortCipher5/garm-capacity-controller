//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// PostTerminalDormantReaderConfig is a separate root-only, pre-enable
// observation recipe. It neither starts stock containers nor authorizes
// an installation, a gateway or the native writer. The same source identity
// and TLS endpoint are retained, but this generation domain is not reusable
// as a normal three-live-container generation.
type PostTerminalDormantReaderConfig struct {
	Enrolled                  EnrolledControllerPlan `json:"enrolled"`
	ManagedEvidenceSHA256     string                 `json:"managed_evidence_sha256"`
	TLS                       securefiles.TLSFiles   `json:"tls"`
	ReaderLeaf                string                 `json:"reader_leaf"`
	ServerSPKI                string                 `json:"server_spki_sha256"`
	ServerLeaf                string                 `json:"server_leaf_sha256"`
	TrustBundleSHA256         string                 `json:"trust_bundle_sha256"`
	SourceIdentity            string                 `json:"source_identity"`
	ExpiresAt                 string                 `json:"expires_at"`
	ExpectedBootRulesetSHA256 string                 `json:"expected_boot_ruleset_sha256,omitempty"`
	ExpectedGeneration        string                 `json:"expected_generation,omitempty"`
}

// CLI-safe fixed labels only. Never include paths, credentials, raw
// transport errors or caller-provided data in a boundary diagnostic.
type dormantReaderDiagnostic string

func (d dormantReaderDiagnostic) Error() string {
	return "post-terminal-dormant predicate=" + string(d)
}
func (d dormantReaderDiagnostic) Unwrap() error { return ErrBoundary }
func DormantReaderDiagnostic(err error) string {
	var d dormantReaderDiagnostic
	if errors.As(err, &d) {
		return d.Error()
	}
	return ""
}

type dormantAuthority struct {
	receipt      gatewaySuccessorReceipt
	journal      initialProviderJournal
	oldReview    gatewaySuccessorReview
	recoveryStop time.Time
	scope        managedsource.DormantScope
	routes       [2]dormantScopeRoute
	fence        StockEgressConfig
	config       PostTerminalDormantReaderConfig
}

type dormantScopeRoute struct{ Pool, Repository, Provider string }

type dormantStockObservation struct {
	topology                  Observation
	firewall                  string
	gatewayStops              [2]restartLifecycleState
	configDevice, configInode uint64
}

func dormantExchangeAllowed(auth bool, pools [2]string, method, path string, token, body, complete bool) bool {
	if !auth {
		return !complete && (method == http.MethodPost && path == "/api/v1/auth/login" && !token && body ||
			method == http.MethodGet && path == "/api/v1/controller" && token && !body)
	}
	return method == http.MethodGet && token && !body && complete &&
		(path == "/api/v1/instances" || path == "/api/v1/pools/"+pools[0] || path == "/api/v1/pools/"+pools[1])
}

func (c PostTerminalDormantReaderConfig) expiry(now time.Time) (time.Time, error) {
	expiry, e := time.Parse(time.RFC3339, c.ExpiresAt)
	if e != nil || expiry.UTC().Format(time.RFC3339) != c.ExpiresAt || !expiry.After(now) || expiry.Sub(now) > 2*time.Hour {
		return time.Time{}, ErrBoundary
	}
	return expiry, nil
}

func dormantSourceIdentity(garmID, controller, spki string) string {
	source := hashBytes([]byte("managed-stock-settings/v1\x00" + garmID + "\x00" + controller))
	return hashBytes([]byte("managed-stock-source/v1\x00https://127.0.0.1:9445\x00" + spki + "\x00" + source + "\x00" + controller))
}

// Server leaf and client trust bundle remain exact throughout the invocation.
// The server issuer is checked by the native pinned client, not inferred from
// the server-side client trust bundle.
func (c PostTerminalDormantReaderConfig) readPublicTLS() ([]byte, []byte, error) {
	for _, path := range []string{c.TLS.CA, c.TLS.Certificate} {
		if ValidateSupervisorFilePath(path) != nil {
			return nil, nil, ErrBoundary
		}
	}
	ca, e := securefiles.Read(c.TLS.CA, 1<<20)
	if e != nil || hashBytes(ca) != c.TrustBundleSHA256 {
		return nil, nil, ErrBoundary
	}
	raw, e := securefiles.Read(c.TLS.Certificate, 1<<20)
	if e != nil {
		return nil, nil, ErrBoundary
	}
	block, tail := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 ||
		hashBytes(block.Bytes) != c.ServerLeaf {
		return nil, nil, ErrBoundary
	}
	return ca, raw, nil
}
func (c PostTerminalDormantReaderConfig) checkPublicTLS() error {
	_, _, e := c.readPublicTLS()
	return e
}

func (c PostTerminalDormantReaderConfig) trust() (*tls.Config, error) {
	ca, certPEM, e := c.readPublicTLS()
	if e != nil || ValidateSupervisorFilePath(c.TLS.Key) != nil {
		return nil, ErrBoundary
	}
	key, e := securefiles.Read(c.TLS.Key, 1<<20)
	if e != nil {
		return nil, ErrBoundary
	}
	defer clear(key)
	trust, e := securefiles.LoadTLSFromPEM(ca, certPEM, key)

	if e != nil || len(trust.Certificates) != 1 || len(trust.Certificates[0].Certificate) != 1 {
		return nil, ErrBoundary
	}
	cert, e := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
	if e != nil || cert.IsCA || hashBytes(cert.RawSubjectPublicKeyInfo) != c.ServerSPKI || hashBytes(cert.Raw) != c.ServerLeaf || hashBytes(cert.Raw) == c.ReaderLeaf {
		return nil, ErrBoundary
	}
	now := time.Now()
	expiry, e := c.expiry(now)
	if e != nil || !cert.NotAfter.After(expiry) || now.Before(cert.NotBefore) ||
		cert.VerifyHostname("127.0.0.1") != nil {
		return nil, ErrBoundary
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth || len(cert.UnknownExtKeyUsage) != 0 || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, ErrBoundary
	}
	trust.ClientCAs = trust.RootCAs
	trust.ClientAuth = tls.RequireAndVerifyClientCert
	trust.MinVersion = tls.VersionTLS13
	trust.MaxVersion = tls.VersionTLS13
	trust.SessionTicketsDisabled = true
	return trust, nil
}

// Read the same immutable succession evidence as the all-stopped pre-plan
// inspector, but never pretend the latter is a live stock observation.
func readDormantAuthority(ctx context.Context, c PostTerminalDormantReaderConfig) (dormantAuthority, error) {
	var a dormantAuthority
	p := c.Enrolled
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || p.Enable || p.WriterOnlyRoutes || p.postTerminalPinned() ||
		p.PausedWriter == nil || p.GatewaySuccessorRestartFromSHA256 == "" || p.TransitionSHA256 != "" ||
		!p.Original.Enrollment.valid() || !digest.MatchString(c.ManagedEvidenceSHA256) || !digest.MatchString(c.ServerSPKI) ||
		!digest.MatchString(c.ReaderLeaf) || !digest.MatchString(c.ServerLeaf) || !digest.MatchString(c.TrustBundleSHA256) || !digest.MatchString(c.SourceIdentity) || c.checkPublicTLS() != nil {
		return a, ErrBoundary
	}
	if _, e := c.expiry(time.Now().UTC()); e != nil {
		return a, ErrBoundary
	}
	f, e := openBootstrapFiles(p.Original.Enrollment.Boundary.AdminSecretDirectory, 0)
	if e != nil {
		return a, ErrBoundary
	}
	defer f.root.Close()
	if !noEnableEffects(f) || !onlyExpectedAttempts(f, p.Original.Enrollment) {
		return a, ErrBoundary
	}
	r, e := p.readSuccessor(f)
	if e != nil || p.GatewaySuccessorRestartFromSHA256 != r.Generation.PassthroughGeneration ||
		r.Generation.ControllerUUID == "" || dormantSourceIdentity(r.Plan.Candidate.GarmID, r.Generation.ControllerUUID, c.ServerSPKI) != c.SourceIdentity {
		return a, ErrBoundary
	}
	j, _, e := gatewaySuccessorHistorical(f, r.Plan)
	if e != nil || j.Stage == nil || j.Evidence == nil {
		return a, ErrBoundary
	}
	raw, _, e := providerFile(f.root, successorPrefix+"review.json", 1<<20, f.uid, false)
	if e != nil || hashBytes(raw) != r.ReviewSHA256 || gatewayrpc.Decode(bytes.NewReader(raw), &a.oldReview) != nil || a.oldReview.Exclusion == nil {
		return a, ErrBoundary
	}
	if r.RecoverySHA256 != "" {
		var recovered gatewaySuccessorRecoveryReview
		raw, _, e = providerFile(f.root, successorRecoveryPrefix+"review.json", 1<<20, f.uid, false)
		if e != nil || gatewayrpc.Decode(bytes.NewReader(raw), &recovered) != nil {
			return a, ErrBoundary
		}
		a.recoveryStop = recovered.Observation.OldFinishedAt
	}
	seals, e := measureStockConfiguration(j.Spec)
	if e != nil || !reflect.DeepEqual(seals, j.Stage.Sealed) || validateSealedConfigSet(seals, j.Stage.Names) != nil ||
		stockRenewalDigest(seals) != c.ManagedEvidenceSHA256 {
		return a, ErrBoundary
	}
	pair := r.Observation.Original.Pair
	if _, e = p.PausedWriter.validate(pair, p.LineageID); e != nil || p.PausedWriter.Generation != 1 {
		return a, ErrBoundary
	}
	pools := slices.Clone(pair.IDs[:])
	slices.Sort(pools)
	repos := slices.Clone(pair.Binding.Repositories[:])
	slices.Sort(repos)
	providers := slices.Clone(p.PausedWriter.ProviderNames[:])
	slices.Sort(providers)
	if pools[0] == pools[1] || repos[0] == repos[1] || providers[0] == providers[1] {
		return a, ErrBoundary
	}
	// Keep the historical stock-only policy coordinates. No writer, owner or
	// ingress connection may be admitted by this pre-enable reader.
	fence := r.Plan.Original.Relay.Config
	fence.Boundary = r.Plan.Candidate
	fence.ExpiresAt = c.ExpiresAt
	fence.ExpectedGeneration = ""
	// Re-measure a strictly narrower stock-only firewall if the historical
	// policy included ingress or writer peers. This command never changes it.
	fence.WriterEndpoint, fence.OwnerAEndpoint, fence.OwnerBEndpoint, fence.IngressPeer = "", "", "", ""
	if fence.NetworkID != r.Generation.NetworkID || fence.validate() != nil {
		return a, ErrBoundary
	}
	for i, id := range pair.IDs {
		a.routes[i] = dormantScopeRoute{id, pair.Binding.Repositories[i], p.PausedWriter.ProviderNames[i]}
	}
	if a.routes[0].Pool > a.routes[1].Pool {
		a.routes[0], a.routes[1] = a.routes[1], a.routes[0]
	}
	a.receipt, a.journal, a.scope, a.fence, a.config = r, j, managedsource.DormantScope{Pools: pools, Repositories: repos, Providers: providers}, fence, c
	return a, nil
}

func exactDormantRows(all, running []string, ids [4]string) bool {
	return len(all) == 4 && len(running) == 2 && sameStrings(all, ids[:]) && sameStrings(running, []string{ids[0], ids[2]})
}

func sameStrings(a, b []string) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	slices.Sort(a)
	slices.Sort(b)
	return slices.Equal(a, b)
}

func dormantLiveState(c restartLifecycleState, id, image string, now, after time.Time) bool {
	start, e := time.Parse(time.RFC3339Nano, c.State.StartedAt)
	return c.ID == id && c.Image == image && c.RestartCount != nil && *c.RestartCount == 0 &&
		c.State.Status == "running" && c.State.Running && c.State.Pid > 1 && !c.State.Paused && !c.State.Restarting && !c.State.Dead &&
		c.State.Error != nil && *c.State.Error == "" && e == nil && !start.After(now) && start.After(after)
}

func dormantGatewayAbsence(spec Specification, boot string) (uint64, uint64, error) {
	dir := filepath.Join(filepath.Dir(spec.AdminSecretDirectory), "controller-config")
	info, e := os.Lstat(dir)
	if e != nil {
		return 0, 0, ErrBoundary
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 65532 {
		return 0, 0, ErrBoundary
	}
	// Reuse the original strict local check, including every /proc gateway
	// process. This measured identity also enters the relay generation.
	review := admission.PostTerminalHeldGatewayReview{BootID: boot, ConfigDirectory: dir,
		ConfigDirectoryDevice: uint64(st.Dev), ConfigDirectoryInode: st.Ino,
		ConfigDirectoryUID: st.Uid, ConfigDirectoryGID: st.Gid}
	if !review.CheckLocalAbsence() || !dormantWritersAbsent() {
		return 0, 0, ErrBoundary
	}
	return uint64(st.Dev), st.Ino, nil
}

// Independent site review must still establish remote/physical fencing.
// Locally reject the retired native writer and any ordinary managed stock
// writer (even read-only), rather than competing for the sole read facade.
func dormantWritersAbsent() bool {
	procs, e := os.ReadDir("/proc")
	if e != nil || len(procs) > 32768 {
		return false
	}
	for _, entry := range procs {
		if _, e := strconv.Atoi(entry.Name()); e != nil {
			continue
		}
		path := filepath.Join("/proc", entry.Name())
		comm, e := os.ReadFile(filepath.Join(path, "comm"))
		if os.IsNotExist(e) {
			continue
		}
		if e != nil {
			return false
		}
		name := strings.TrimSpace(string(comm))
		if name == "capacity-tier1-" || name == "capacity-tier1-writer" {
			return false
		}
		exe, e := os.Readlink(filepath.Join(path, "exe"))
		if e == nil {
			switch filepath.Base(strings.TrimSuffix(exe, " (deleted)")) {
			case "capacity-tier1-writer", "capacity-managed-writer":
				return false
			}
		} else if name == "capacity-manage" || name == "capacity-managed-writer" {
			// The reader itself shares the truncated capacity-managed name;
			// do not guess an inaccessible process is our read-only binary.
			if !os.IsNotExist(e) {
				return false
			}
			if _, e = os.Stat(path); e == nil {
				return false
			}
		}
	}
	return true
}

func checkDormantListeners(pid int) error {
	if checkListeners(pid) != nil {
		return ErrBoundary
	}
	for _, name := range []string{"tcp", "tcp6"} {
		b, e := boundedRead(fmt.Sprintf("/proc/%d/net/%s", pid, name), 4<<20)
		if e != nil {
			return ErrBoundary
		}
		if !noDormantGatewayListener(string(b)) {
			return ErrBoundary
		}
	}
	return nil
}

func noDormantGatewayListener(raw string) bool {
	for _, line := range strings.Split(raw, "\n")[1:] {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if len(f) < 4 {
			return false
		}
		if f[3] == "0A" && (strings.HasSuffix(f[1], ":24E3") || strings.HasSuffix(f[1], ":24E4")) {
			return false
		}
	}
	return true
}

// A numeric nsfs inode can be recycled on the same boot. The retained
// process start tick, not the PID or namespace inode alone, identifies the
// old process generation. Prove every historic peer absent: a reused PID
// must have a strictly newer start tick; inaccessible/ambiguous reads hold.
func historicalPeerGenerationsAbsent(old initialControllerURLGeneration, readStart func(int) (uint64, error)) bool {
	if readStart == nil {
		return false
	}
	seen := map[int]bool{}
	for i, pid := range old.PIDs {
		if pid <= 1 || seen[pid] || old.Starts[i] == 0 {
			return false
		}
		seen[pid] = true
		start, err := readStart(pid)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil || start <= old.Starts[i] {
			return false
		}
	}
	return true
}

// Validate the fresh shared private namespace and actual process generations.
// Namespace numbers are observations, not ever-increasing generation IDs.
// This is dedicated to the held two-live topology, not generic Observe.
func freshDormantPeerGenerations(old initialControllerURLGeneration, current Observation, self string, readStart func(int) (uint64, error)) bool {
	if self == "" || current.namespace == "" || current.namespace == self || current.namespaceIno == 0 ||
		current.containerPIDs[0] <= 1 || current.containerPIDs[2] <= 1 || current.containerPIDs[0] == current.containerPIDs[2] ||
		current.containerPIDs[1] != 0 || current.containerStarts[1] != 0 ||
		current.containerStarts[0] <= max(old.Starts[0], old.Starts[1], old.Starts[2]) || current.containerStarts[2] <= max(old.Starts[0], old.Starts[1], old.Starts[2]) {
		return false
	}
	return historicalPeerGenerationsAbsent(old, readStart)
}

// measure uses the retained authority, not caller-selected replacement IDs.
// Only the two live processes are measured; there is no synthetic gateway PID.
func (a dormantAuthority) measure(ctx context.Context, deep, bootOnly bool) (dormantStockObservation, error) {
	var out dormantStockObservation
	if ctx == nil || ctx.Err() != nil {
		return out, ErrBoundary
	}
	bounded, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ctx = bounded
	if deep {
		current, e := readDormantAuthority(ctx, a.config)
		if e != nil || !reflect.DeepEqual(current, a) {
			return out, ErrBoundary
		}
	} else {
		if _, e := a.config.expiry(time.Now().UTC()); e != nil || a.config.checkPublicTLS() != nil {
			return out, ErrBoundary
		}
		f, e := openBootstrapFiles(a.receipt.Plan.Candidate.AdminSecretDirectory, 0)
		if e != nil {
			return out, ErrBoundary
		}
		allowed := noEnableEffects(f) && onlyExpectedAttempts(f, a.config.Enrolled.Original.Enrollment)
		f.root.Close()
		if !allowed {
			return out, ErrBoundary
		}
	}
	r := a.receipt
	spec := r.Plan.Candidate
	old := r.Plan.Original.Original.Enrollment.Boundary
	ids := [4]string{spec.GarmID, spec.ControllerID, spec.IngressID, old.ControllerID}
	images := [4]string{spec.GarmImage, spec.ControllerImage, spec.IngressImage, old.ControllerImage}
	pins := [4]string{a.journal.Evidence.Definitions[0], r.Observation.CandidateDefinitionSHA256, a.journal.Evidence.Definitions[2], r.Observation.OriginalDefinitionSHA256}
	d, e := openRestartDocker(spec.DockerSocket)
	if e != nil {
		return out, ErrBoundary
	}
	defer d.transport.CloseIdleConnections()
	inventory := func() bool {
		var all, live []struct{ ID string }
		if initialReadDockerJSON(ctx, d, "/containers/json?all=1", &all) != nil || initialReadDockerJSON(ctx, d, "/containers/json", &live) != nil {
			return false
		}
		x, y := []string{}, []string{}
		for _, v := range all {
			x = append(x, v.ID)
		}
		for _, v := range live {
			y = append(y, v.ID)
		}
		return exactDormantRows(x, y, ids)
	}
	if !inventory() {
		return out, dormantReaderDiagnostic("exact-container-inventory")
	}
	var rows [4]container
	var states [4]restartLifecycleState
	var definitions [4]successorFullDefinition
	for i, id := range ids {
		path := "/containers/" + id + "/json"
		var raw json.RawMessage
		// Decode the same complete inspect response into all three views,
		// not three potentially inconsistent Docker responses.
		if initialReadDockerJSON(ctx, d, path, &raw) != nil || json.Unmarshal(raw, &rows[i]) != nil || json.Unmarshal(raw, &states[i]) != nil ||
			json.Unmarshal(raw, &definitions[i]) != nil || rows[i].ID != id || rows[i].Image != images[i] || !matchesEnrolledDefinition(rows[i], pins[i]) ||
			rows[i].State.Pid != states[i].State.Pid || rows[i].State.Status != states[i].State.Status ||
			rows[i].State.Running != states[i].State.Running || rows[i].State.StartedAt != states[i].State.StartedAt {
			return out, ErrBoundary
		}
		for _, m := range rows[i].Mounts {
			if m.Source == "" && m.Destination == "/tmp" {
				continue
			}
			real, e := filepath.EvalSymlinks(m.Source)
			if e != nil || real != m.Source {
				return out, ErrBoundary
			}
		}
		if i == 1 || i == 3 {
			if !validPostTerminalStoppedContainer(states[i], definitions[i], id, images[i], time.Now().UTC()) {
				return out, ErrBoundary
			}
		} else if !dormantLiveState(states[i], id, images[i], time.Now().UTC(), r.CompletedAt) {
			return out, ErrBoundary
		}
	}
	start, e := time.Parse(time.RFC3339Nano, states[3].State.StartedAt)
	stop, se := time.Parse(time.RFC3339Nano, states[3].State.FinishedAt)
	if e != nil || se != nil || !start.Before(a.oldReview.IssuedAt) || stop.Before(a.oldReview.IssuedAt) || !stop.Before(a.oldReview.ExpiresAt) ||
		r.RecoverySHA256 != "" && !stop.Equal(a.recoveryStop) {
		return out, ErrBoundary
	}
	if validateContainerStates(spec, [3]container{rows[0], rows[1], rows[2]}, [3]bool{true, false, true}) != nil {
		return out, dormantReaderDiagnostic("container-boundary")
	}
	// Keep the full historical gateway definition commitment, allowing only
	// the original explicit Moby compatibility projections, never a new hash.
	if h, e := checkedSharedGatewayDefinitionState(definitions[3], definitions[1], definitions[0], spec.GarmID, rows[1], true, r.Observation.FullDefinitionSHA256); e != nil || h != r.Observation.FullDefinitionSHA256 {
		h, e = checkedRestartSharedGatewayDefinitionState(definitions[3], definitions[1], definitions[0], spec.GarmID, rows[1], r.Observation.FullDefinitionSHA256, true)
		if e != nil || h != r.Observation.FullDefinitionSHA256 {
			return out, ErrBoundary
		}
	}
	boot, e := boundedRead("/proc/sys/kernel/random/boot_id", 128)
	if e != nil || strings.TrimSpace(string(boot)) != r.Generation.BootID {
		return out, ErrBoundary
	}
	o := Observation{ids: [3]string{ids[0], ids[1], ids[2]}, specification: spec, garmPID: rows[0].State.Pid}
	for _, i := range []int{0, 2} {
		pid := rows[i].State.Pid
		t, e := processStartTime(pid)
		path := fmt.Sprintf("/proc/%d/ns/net", pid)
		ns, ne := os.Readlink(path)
		info, ie := os.Stat(path)
		if e != nil || ne != nil || ie != nil || t <= r.Generation.Starts[i] || ns == "" {
			return out, ErrBoundary
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok || st.Ino == 0 {
			return out, ErrBoundary
		}
		if i == 0 {
			o.namespace, o.namespaceDev, o.namespaceIno, o.processStart = ns, uint64(st.Dev), st.Ino, t
		} else if o.namespace != ns || o.namespaceDev != uint64(st.Dev) || o.namespaceIno != st.Ino {
			return out, ErrBoundary
		}
		o.containerPIDs[i], o.containerStarts[i] = pid, t
	}
	self, e := os.Readlink("/proc/self/ns/net")
	if e != nil || !freshDormantPeerGenerations(r.Generation, o, self, processStartTime) {
		return out, dormantReaderDiagnostic("historical-process-generation")
	}
	if checkDormantListeners(o.garmPID) != nil {
		return out, dormantReaderDiagnostic("stock-listeners")
	}
	dev, inode, e := dormantGatewayAbsence(spec, r.Generation.BootID)
	if e != nil {
		return out, ErrBoundary
	}
	o.at = time.Now().UTC()
	// Deep checks bind the immutable original authority, retained live DB
	// and stock executable at startup and around the complete response. Each
	// individual relay/session check still freshly measures the real topology,
	// custody, process generation and exact live firewall; no live observation
	// is cached between connections or upstream requests.
	if deep {
		gen := r.Generation
		gen.PIDs = o.containerPIDs
		if retainedStockDB(ctx, a.journal, gen) != nil {
			return out, dormantReaderDiagnostic("retained-stock-database")
		}
		root, e := os.OpenRoot(fmt.Sprintf("/proc/%d/root", o.garmPID))
		if e != nil {
			return out, ErrBoundary
		}
		exe, ee := os.Stat(fmt.Sprintf("/proc/%d/exe", o.garmPID))
		ve := ErrBoundary
		if ee == nil {
			ve = verifyDormantExecutable(root, StockGARM022AMD64SHA256, exe)
		}
		root.Close()
		if ve != nil {
			return out, dormantReaderDiagnostic("stock-executable")
		}
	}
	var fw string
	if bootOnly {
		raw, e := rawStockBootRuleset(ctx, a.fence, o)
		if e != nil {
			return out, dormantReaderDiagnostic("safe-boot-ruleset")
		}
		fw = hashBytes(raw)
	} else {
		fw, e = observeStockEgressPolicy(ctx, a.fence, o)
		if e != nil || !digest.MatchString(fw) {
			return out, dormantReaderDiagnostic("stock-only-firewall")
		}
	}
	// Both stopped states and both live process/namespace identities must
	// survive the entire observation; fail closed rather than infer a retry.
	for i, id := range ids {
		var st restartLifecycleState
		if initialReadDockerJSON(ctx, d, "/containers/"+id+"/json", &st) != nil ||
			!reflect.DeepEqual(st, states[i]) {
			return out, ErrBoundary
		}
		if i == 0 || i == 2 {
			pid := o.containerPIDs[i]
			t, e := processStartTime(pid)
			path := fmt.Sprintf("/proc/%d/ns/net", pid)
			ns, ne := os.Readlink(path)
			info, ie := os.Stat(path)
			if e != nil || ne != nil || ie != nil || t != o.containerStarts[i] || ns != o.namespace {
				return out, dormantReaderDiagnostic("live-process-drift")
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok || uint64(st.Dev) != o.namespaceDev || st.Ino != o.namespaceIno {
				return out, dormantReaderDiagnostic("live-namespace-drift")
			}
		}
	}
	finalSelf, se := os.Readlink("/proc/self/ns/net")
	if se != nil || finalSelf != self {
		return out, dormantReaderDiagnostic("observer-namespace-drift")
	}
	dev2, inode2, e := dormantGatewayAbsence(spec, r.Generation.BootID)
	if e != nil || dev != dev2 || inode != inode2 || !inventory() || checkDormantListeners(o.garmPID) != nil ||
		!freshDormantPeerGenerations(r.Generation, o, self, processStartTime) || ctx.Err() != nil {
		return out, ErrBoundary
	}
	o.at = time.Now().UTC()
	return dormantStockObservation{o, fw, [2]restartLifecycleState{states[1], states[3]}, dev, inode}, nil
}

func dormantReaderGeneration(a dormantAuthority, o dormantStockObservation) (string, error) {
	t := o.topology
	if t.namespace == "" || t.garmPID <= 1 || t.containerPIDs[0] != t.garmPID || t.containerPIDs[1] != 0 || t.containerStarts[1] != 0 ||
		t.containerPIDs[2] <= 1 || t.containerStarts[0] == 0 || t.containerStarts[2] == 0 || t.namespaceIno == 0 ||
		!digest.MatchString(o.firewall) || o.configDevice == 0 || o.configInode == 0 {
		return "", ErrBoundary
	}
	c := a.config
	c.ExpectedGeneration = ""
	c.ExpectedBootRulesetSHA256 = ""
	data := struct {
		Config                                                     PostTerminalDormantReaderConfig
		StockID, ControllerUUID, Namespace, Firewall               string
		NamespaceDevice, NamespaceInode, ConfigDevice, ConfigInode uint64
		IDs                                                        [3]string
		PIDs                                                       [3]int
		Starts                                                     [3]uint64
		Stops                                                      [2]restartLifecycleState
	}{c, a.receipt.Plan.Candidate.GarmID, a.receipt.Generation.ControllerUUID, t.namespace, o.firewall, t.namespaceDev, t.namespaceIno, o.configDevice, o.configInode, t.ids, t.containerPIDs, t.containerStarts, o.gatewayStops}
	raw, e := json.Marshal(data)
	if e != nil {
		return "", ErrBoundary
	}
	return hashBytes(append([]byte("garm-private-post-terminal-dormant-reader/v1\x00"), raw...)), nil
}

func dormantPayload(scope managedsource.DormantScope, routes [2]dormantScopeRoute, raw []byte, poolBytes [][]byte) (managedsource.DormantStock022, error) {
	var zero managedsource.DormantStock022
	empty := bytes.TrimSpace(raw)
	if len(empty) < 2 || empty[0] != '[' || empty[len(empty)-1] != ']' || len(bytes.TrimSpace(empty[1:len(empty)-1])) != 0 || len(poolBytes) != 2 ||
		len(scope.Pools) != 2 || len(scope.Repositories) != 2 || len(scope.Providers) != 2 {
		return zero, ErrBoundary
	}
	out := managedsource.DormantStock022{ExecutableSHA256: StockGARM022AMD64SHA256, Scope: scope, Pools: make([]json.RawMessage, 2)}
	repos := map[string]bool{}
	providers := map[string]bool{}
	for i, p := range poolBytes {
		n, e := stockidentity.NormalizeDormantStock022(p)
		facts, pe := stockidentity.ParseFacts(n)
		if e != nil || pe != nil || facts.Pool != scope.Pools[i] || facts.Pool != routes[i].Pool || facts.Repository != routes[i].Repository || facts.Provider != routes[i].Provider || !slices.Contains(scope.Repositories, facts.Repository) ||
			!slices.Contains(scope.Providers, facts.Provider) || repos[facts.Repository] || providers[facts.Provider] {
			return zero, ErrBoundary
		}
		repos[facts.Repository], providers[facts.Provider] = true, true
		out.Pools[i] = n
	}
	return out, nil
}

func dormantReaderHandler(a dormantAuthority, read func(context.Context, string, []string) ([]byte, [][]byte, error), identity, controller func() string) http.Handler {
	active := make(chan struct{}, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != managedsource.DormantInventoryPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
			(r.Body != nil && r.Body != http.NoBody) || r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.PeerCertificates) == 0 ||
			hashBytes(r.TLS.PeerCertificates[0].Raw) != a.config.ReaderLeaf || hashBytes(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo) == a.config.ServerSPKI {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		nonces, generations := r.Header.Values(managedsource.DormantRecoveryNonceHeader), r.Header.Values(managedsource.DormantGenerationHeader)
		recovery := len(nonces) != 0 || len(generations) != 0
		if recovery && (len(nonces) != 1 || len(generations) != 1 || !digest.MatchString(nonces[0]) ||
			nonces[0] == strings.Repeat("0", 64) || !digest.MatchString(a.config.ExpectedGeneration) || generations[0] != a.config.ExpectedGeneration) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.WriteHeader(http.StatusConflict)
			return
		}
		raw, pools, e := read(r.Context(), StockGARM022AMD64SHA256, a.scope.Pools)
		out, pe := dormantPayload(a.scope, a.routes, raw, pools)
		if e != nil || pe != nil || identity() == "" || controller() != a.receipt.Generation.ControllerUUID {
			w.WriteHeader(http.StatusConflict)
			return
		}
		if recovery {
			// In ServePostTerminalDormantReader, read has checked the
			// exact actual loaded generation both before and after the raw
			// stock inventory. Only this dedicated reader can mint the
			// challenge-bound recovery headers; legacy responses are unchanged.
			w.Header().Set(managedsource.DormantRecoveryNonceHeader, nonces[0])
			w.Header().Set(managedsource.DormantGenerationHeader, a.config.ExpectedGeneration)
		}
		w.Header().Set(managedsource.SourceHeader, identity())
		w.Header().Set(managedsource.ControllerHeader, controller())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		_ = json.NewEncoder(w).Encode(out)
	})
}

// Inspect does not open listeners or issue authentication requests. The
// independent reviewer must pin the measured generation before Serve.
func InspectPostTerminalDormantReader(ctx context.Context, c PostTerminalDormantReaderConfig) (string, error) {
	if c.ExpectedGeneration != "" || c.ExpectedBootRulesetSHA256 != "" {
		return "", ErrBoundary
	}
	if _, e := c.trust(); e != nil {
		return "", e
	}
	a, e := readDormantAuthority(ctx, c)
	if e != nil {
		return "", e
	}
	o, e := a.measure(ctx, true, false)
	if e != nil {
		return "", e
	}
	return dormantReaderGeneration(a, o)
}

// Serve installs only the fixed TLS reader in the retained stock namespace and
// the matching loopback TCP relay. Neither generic management handler nor a
// native gateway/writer is constructed. Each TLS exchange and relay connection
// re-observes the same generation; drift cancels the bounded service.
func ServePostTerminalDormantReader(ctx context.Context, c PostTerminalDormantReaderConfig) error {
	if ctx == nil || ctx.Err() != nil || !digest.MatchString(c.ExpectedGeneration) || c.ExpectedBootRulesetSHA256 != "" {
		return ErrBoundary
	}
	expiry, e := c.expiry(time.Now().UTC())
	if e != nil {
		return e
	}
	ctx, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	trust, e := c.trust()
	if e != nil {
		return e
	}
	a, e := readDormantAuthority(ctx, c)
	if e != nil {
		return e
	}
	f, e := openBootstrapFiles(a.receipt.Plan.Candidate.AdminSecretDirectory, 0)
	if e != nil {
		return e
	}
	defer f.root.Close()
	lock, e := lockProviderTransition(f)
	if e != nil {
		return e
	}
	defer lock.Close()
	var drift atomic.Bool
	checkMode := func(ctx context.Context, deep bool) (Observation, error) {
		o, e := a.measure(ctx, deep, false)
		if e != nil {
			drift.Store(true)
			cancel()
			return Observation{}, ErrBoundary
		}
		g, e := dormantReaderGeneration(a, o)
		if e != nil || g != c.ExpectedGeneration {
			drift.Store(true)
			cancel()
			return Observation{}, ErrBoundary
		}
		return o.topology, nil
	}
	check := func(ctx context.Context) (Observation, error) { return checkMode(ctx, false) }
	if _, e = checkMode(ctx, true); e != nil {
		return e
	}
	poolIDs := [2]string{a.scope.Pools[0], a.scope.Pools[1]}
	session, e := openSession(ctx, a.receipt.Plan.Candidate, check, poolIDs)
	if e != nil {
		return e
	}
	defer session.Close()
	if session.ControllerID() != a.receipt.Generation.ControllerUUID {
		return ErrBoundary
	}
	inner, e := session.Listen(ctx)
	if e != nil {
		return e
	}
	defer inner.Close()
	outer, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:9445")
	if e != nil {
		return ErrBoundary
	}
	defer outer.Close()
	if _, e = check(ctx); e != nil {
		return e
	}
	read := func(ctx context.Context, exe string, pools []string) ([]byte, [][]byte, error) {
		if _, e := checkMode(ctx, true); e != nil {
			return nil, nil, e
		}
		raw, rows, e := session.ReadDormantStock022(ctx, exe, pools)
		if e != nil {
			return nil, nil, e
		}
		if _, e = checkMode(ctx, true); e != nil {
			return nil, nil, e
		}
		return raw, rows, nil
	}
	httpServer := &http.Server{Handler: dormantReaderHandler(a, read, session.Identity, session.ControllerID), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, MaxHeaderBytes: 8192}
	defer httpServer.Close()
	stopped := context.AfterFunc(ctx, func() { httpServer.Close(); outer.Close() })
	defer stopped()
	done := make(chan error, 1)
	go func() { e := httpServer.Serve(tls.NewListener(inner, trust)); cancel(); done <- e }()
	dial := func(ctx context.Context, o Observation) (net.Conn, error) {
		ns, e := o.OpenNetworkNamespace()
		if e != nil {
			return nil, e
		}
		defer ns.Close()
		return dialNamespaceAddress(ctx, ns, "127.0.0.1:9445")
	}
	relayErr := servePrivatePassthrough(ctx, outer, "127.0.0.1", check, dial)
	cancel()
	_ = httpServer.Close()
	serverErr := <-done
	if drift.Load() || relayErr != nil || serverErr != nil && serverErr != http.ErrServerClosed {
		return ErrBoundary
	}
	return nil
}

// Boot review is a different domain from the live fenced reader generation.
// It binds the exact fresh two-live/four-retained topology and the complete
// observed safe initial ruleset; no generic three-live pin is accepted.
func dormantBootPin(a dormantAuthority, o dormantStockObservation) (string, error) {
	g, e := dormantReaderGeneration(a, o)
	if e != nil {
		return "", ErrBoundary
	}
	return hashBytes([]byte("stock-egress-post-terminal-dormant-boot/v1\x00" + g)), nil
}

func sameDormantTopology(a, b dormantStockObservation) bool {
	return samePassthroughGeneration(a.topology, b.topology) && a.configDevice == b.configDevice && a.configInode == b.configInode &&
		reflect.DeepEqual(a.gatewayStops, b.gatewayStops)
}

// InspectPostTerminalDormantBoot is a read-only preflight, used only while
// the independently fenced stock and ingress are live on their exact new
// internal netns and both gateway containers remain stopped. The existing
// strict safe-boot ruleset parser is reused unchanged.
func InspectPostTerminalDormantBoot(ctx context.Context, c PostTerminalDormantReaderConfig) (string, error) {
	if c.ExpectedGeneration != "" || c.ExpectedBootRulesetSHA256 != "" {
		return "", ErrBoundary
	}
	a, e := readDormantAuthority(ctx, c)
	if e != nil {
		return "", e
	}
	o, e := a.measure(ctx, true, true)
	if e != nil {
		return "", e
	}
	return dormantBootPin(a, o)
}

// CommissionPostTerminalDormantFirewall is explicitly separate from the
// reader, native plan and owner permit. Only an actual independently reviewed
// exact boot pin can authorize this one bounded, stock-only nftables program.
// It never creates a network, starts a peer, opens a listener, or activates
// any writer/gateway. An uncertain result requires inspection, not a retry.
func CommissionPostTerminalDormantFirewall(ctx context.Context, c PostTerminalDormantReaderConfig) error {
	if ctx == nil || ctx.Err() != nil || c.ExpectedGeneration != "" || !digest.MatchString(c.ExpectedBootRulesetSHA256) ||
		!stockInspectionExecutable("/usr/bin/nsenter") || !stockInspectionExecutable("/usr/sbin/nft") {
		return ErrBoundary
	}
	ctx, stop := context.WithTimeout(ctx, 30*time.Second)
	defer stop()
	a, e := readDormantAuthority(ctx, c)
	if e != nil {
		return e
	}
	f, e := openBootstrapFiles(a.receipt.Plan.Candidate.AdminSecretDirectory, 0)
	if e != nil {
		return e
	}
	defer f.root.Close()
	lock, e := lockProviderTransition(f)
	if e != nil {
		return e
	}
	defer lock.Close()
	first, e := a.measure(ctx, true, true)
	if e != nil {
		return e
	}
	pin, e := dormantBootPin(a, first)
	if e != nil || pin != c.ExpectedBootRulesetSHA256 {
		return ErrBoundary
	}
	after, e := a.measure(ctx, false, true)
	if e != nil || !sameDormantTopology(first, after) || first.firewall != after.firewall {
		return ErrBoundary
	}
	pin, e = dormantBootPin(a, after)
	if e != nil || pin != c.ExpectedBootRulesetSHA256 {
		return ErrBoundary
	}
	ns, e := after.topology.OpenNetworkNamespace()
	if e != nil {
		return e
	}
	defer ns.Close()
	// Do not accept an operator-supplied namespace path or raw script.
	raw, e := rawStockBootRuleset(ctx, a.fence, after.topology)
	if e != nil || hashBytes(raw) != first.firewall {
		return ErrBoundary
	}
	script, e := stockFirewallScript(a.fence)
	if e != nil {
		return ErrBoundary
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/nsenter", "--net=/proc/self/fd/3", "--", "/usr/sbin/nft", "-f", "-")
	cmd.ExtraFiles = []*os.File{ns}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(script)
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard
	if cmd.Run() != nil {
		return ErrBoundary
	}
	// The raw boot pin cannot be replayed once this exact firewall is
	// installed. Verify the actual final ruleset and unchanged topology.
	fresh, e := a.measure(ctx, true, false)
	if e != nil || !sameDormantTopology(after, fresh) {
		return ErrBoundary
	}
	return nil
}
