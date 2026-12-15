//go:build linux

package nativeapi

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/runnercpu"
	"golang.org/x/sys/unix"
)

// GuardedDirDaemon binds the isolated daemon socket and its independently
// measured peer. Creating the scope and fencing other writes are the separate
// host owner's responsibility. This adapter never starts or adopts a daemon.
type GuardedDirDaemon struct {
	Socket        string
	PID           int
	LXCVersion    string
	PoolSource    string
	StorageSource string
	CgroupRoot    string
	Allocation    nativeidentity.DirAllocation
	OwnerBoundary func(context.Context) error
}

type GuardedDirClient struct {
	transport        *Client
	daemon           GuardedDirDaemon
	executable       *os.File
	pidfd            int
	attachmentLive   func(context.Context, string) error
	capsuleBroker    string
	capsuleShutdown  func(string) error
	capsuleJournal   *os.File
	shutdownMu       sync.Mutex
	shutdownTerminal string
	mu               sync.Mutex
}

func dirDaemonExecutable(pid int, expectedUID uint32) (*os.File, os.FileInfo, error) {
	f, err := os.Open("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return nil, nil, ErrNative
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Mode().Perm()&0111 == 0 ||
		info.Sys().(*syscall.Stat_t).Uid != expectedUID || info.Size() <= 0 || info.Size() > 128<<20 {
		_ = f.Close()
		return nil, nil, ErrNative
	}
	return f, info, nil
}

func pinDirDaemonExecutable(ctx context.Context, pid int, uid uint32, expected string) (*os.File, os.FileInfo, error) {
	f, pin, err := dirDaemonExecutable(pid, uid)
	if err != nil {
		return nil, nil, err
	}
	digest := sha256.New()
	read, err := io.Copy(digest, io.LimitReader(f, pin.Size()+1))
	if err != nil || read != pin.Size() || hex.EncodeToString(digest.Sum(nil)) != expected || ctx.Err() != nil {
		_ = f.Close()
		return nil, nil, ErrNative
	}
	return f, pin, nil
}

func matchesDirDaemonExecutable(pid int, uid uint32, pin os.FileInfo) bool {
	f, info, err := dirDaemonExecutable(pid, uid)
	if err != nil {
		return false
	}
	defer f.Close()
	return os.SameFile(info, pin)
}

func openPrivateSocket(path string) (os.FileInfo, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, ErrNative
	}
	const flags = unix.O_PATH | unix.O_CLOEXEC
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: flags, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, ErrNative
	}
	f := os.NewFile(uintptr(fd), "guarded-dir-incus-socket")
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm()&0077 != 0 || info.Sys().(*syscall.Stat_t).Uid != 0 {
		return nil, ErrNative
	}
	return info, nil
}

func NewGuardedDirClient(ctx context.Context, d GuardedDirDaemon, p Policy) (*GuardedDirClient, error) {
	a := d.Allocation
	pool, ok := p.spec.Pools[a.GARMPoolID]
	if ctx == nil || !a.Valid() || d.PID <= 1 || !validNativeDriverVersion(d.LXCVersion) || d.OwnerBoundary == nil ||
		d.OwnerBoundary(ctx) != nil || a.NativeProject != "default" || !ok || p.spec.Version != GuardedDirPolicyVersion ||
		p.Digest() != a.PolicyDigest || p.DomainID() != a.DomainID || p.Host() != a.Host || p.Controller() != a.Controller ||
		pool.StoragePool != a.NativePool || !filepath.IsAbs(d.PoolSource) || filepath.Clean(d.PoolSource) != d.PoolSource || d.PoolSource == "/" {
		return nil, ErrNative
	}
	pin, err := openPrivateSocket(d.Socket)
	if err != nil {
		return nil, err
	}
	pidfd, err := unix.PidfdOpen(d.PID, 0)
	if err != nil {
		return nil, ErrNative
	}
	d.StorageSource = d.PoolSource
	out := &GuardedDirClient{daemon: d, pidfd: pidfd}
	file, executable, err := pinDirDaemonExecutable(ctx, d.PID, 0, p.spec.NativeSHA256)
	out.executable = file
	if err != nil || !out.peerAlive() {
		out.Close()
		return nil, ErrNative
	}
	rt := &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: 3 * time.Second}
	rt.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		info, err := openPrivateSocket(d.Socket)
		if err != nil || !os.SameFile(info, pin) || !out.peerAlive() || !matchesDirDaemonExecutable(d.PID, 0, executable) || d.OwnerBoundary(ctx) != nil {
			return nil, ErrNative
		}
		dialer := net.Dialer{Timeout: 2 * time.Second}
		connection, err := dialer.DialContext(ctx, "unix", d.Socket)
		if err != nil {
			return nil, ErrNative
		}
		uc := connection.(*net.UnixConn)
		raw, err := uc.SyscallConn()
		if err != nil {
			connection.Close()
			return nil, ErrNative
		}
		var peer *unix.Ucred
		err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		info, statErr := openPrivateSocket(d.Socket)
		if err != nil || statErr != nil || peer == nil || peer.Uid != 0 || int(peer.Pid) != d.PID ||
			!os.SameFile(info, pin) || !matchesDirDaemonExecutable(d.PID, 0, executable) || !out.peerAlive() || d.OwnerBoundary(ctx) != nil {
			connection.Close()
			return nil, ErrNative
		}
		return connection, nil
	}
	out.transport = &Client{policy: p, http: &http.Client{Transport: rt, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}}
	raw, err := out.transport.read(ctx, "/1.0/storage-pools")
	pools, listErr := resourceList(raw)
	if err != nil || listErr != nil || len(pools) != 1 || pools[0] != "/1.0/storage-pools/"+a.NativePool || out.scope(ctx) != nil {
		out.Close()
		return nil, ErrNative
	}
	return out, nil
}

func validNativeDriverVersion(v string) bool {
	if len(v) < 5 || len(v) > 24 {
		return false
	}
	for _, c := range v {
		if (c < '0' || c > '9') && c != '.' {
			return false
		}
	}
	return true
}

func (c *GuardedDirClient) Close() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pidfd >= 0 {
		_ = unix.Close(c.pidfd)
		c.pidfd = -1
	}
	if c.executable != nil {
		_ = c.executable.Close()
		c.executable = nil
	}
}

func (c *GuardedDirClient) peerAlive() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pidfd < 0 {
		return false
	}
	n, err := unix.Poll([]unix.PollFd{{Fd: int32(c.pidfd), Events: unix.POLLIN}}, 0)
	return err == nil && n == 0
}

func (c *GuardedDirClient) scope(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || !c.peerAlive() || c.daemon.OwnerBoundary(ctx) != nil {
		return ErrNative
	}
	a := c.daemon.Allocation
	raw, err := c.transport.read(ctx, "/1.0")
	if err != nil || !protectedStartupListenersEmpty(raw) {
		return ErrNative
	}
	id, err := parsePinnedIncusIdentity(raw, a.DomainID, time.Now().UTC(), GuardedDirNativeVersion, c.daemon.LXCVersion, a.NativeProject)
	if err != nil || id.key != a.NativeServerKey || id.origin != a.NativeOrigin || id.scope != a.NativeScope {
		return ErrNative
	}
	raw, err = c.transport.read(ctx, "/1.0/storage-pools/"+a.NativePool)
	if err != nil {
		return ErrNative
	}
	if !guardedDirPoolMatches(raw, a.NativePool, c.daemon.PoolSource) {
		return ErrNative
	}
	return nil
}

func guardedDirPoolMatches(raw []byte, pool, source string) bool {
	m, err := syncMetadata(raw)
	if err != nil {
		return false
	}
	for k, want := range map[string]string{"name": pool, "driver": "dir", "status": "Created"} {
		fieldValue, err := field[string](m, k)
		if err != nil || fieldValue != want {
			return false
		}
	}
	config, err := stringMap(m["config"])
	return err == nil && config["source"] == source
}

func (c *GuardedDirClient) CheckScope(ctx context.Context) error { return c.scope(ctx) }

// CheckDispatchAttachment requires the live guardian for the exact runner
// before the owner consumes CREATE, bootstrap or START claims.
func (c *GuardedDirClient) CheckDispatchAttachment(ctx context.Context, runner string) error {
	if c == nil || (c.daemon.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout && c.attachmentLive == nil) {
		return ErrNative
	}
	if c.attachmentLive != nil {
		if c.transport == nil {
			return ErrNative
		}
		a := c.daemon.Allocation
		if c.transport.policy.spec.Pools[a.GARMPoolID].RequireDIRQuota && !runnercpu.CheckCapsule(a.BootID, a.GARMPoolID, c.daemon.CgroupRoot, true) {
			return ErrNative
		}
		return c.attachmentLive(ctx, runner)
	}
	return nil
}

// Prepare uses only the existing closed protected runner compiler and binds
// the exact allocation to its native configuration. No intermediate shell or
// generic request/command forwarding exists.
func (c *GuardedDirClient) Prepare(a Allocation, userData string) (Prepared, error) {
	if c == nil || c.transport == nil {
		return Prepared{}, ErrPolicy
	}
	if c.daemon.Allocation.StorageLayout == nativeidentity.DirCapsuleLayout {
		payload, err := protectedboot.Decode([]byte(userData))
		if err != nil || payload.Mediation == nil || payload.Mediation.ProxyURL != "http://"+c.capsuleBroker {
			return Prepared{}, ErrPolicy
		}
	}
	return PrepareGuardedDir(c.transport.policy, c.daemon.Allocation, a, userData)
}

// PrepareGuardedDir computes the exact same body at the writer and owner.
// Staged CREATEs carry only the allocation marker and keep JIT files in memory.
func PrepareGuardedDir(policy Policy, original nativeidentity.DirAllocation, a Allocation, userData string) (Prepared, error) {
	expected := original.RequestKey
	if original.Staged() {
		expected = nativeidentity.Fingerprint([]byte(a.Controller + "\x00" + a.Pool + "\x00" + a.Name))
	}
	if !original.Valid() || policy.spec.Version != GuardedDirPolicyVersion || policy.Digest() != original.PolicyDigest ||
		policy.DomainID() != original.DomainID || policy.Host() != original.Host || policy.Controller() != original.Controller ||
		a.RequestKey != expected || a.Pool != original.GARMPoolID || policy.spec.Pools[a.Pool].StoragePool != original.NativePool ||
		a.Disk <= 0 || a.Disk > (1<<50)/(1<<20) || uint64(a.Disk)*(1<<20) < original.AllocatedBytes {
		return Prepared{}, ErrPolicy
	}
	capsule := original.StorageLayout == nativeidentity.DirCapsuleLayout
	if policy.spec.Pools[a.Pool].RequireDIRQuota && !capsule {
		return Prepared{}, ErrPolicy
	}
	if image := policy.spec.Pools[a.Pool].ProtectedImage; image != nil && image.Layout != nil && !capsule {
		// Reject the wrong topology before the writer can dispatch CREATE.
		return Prepared{}, ErrPolicy
	}
	if capsule {
		if policy.spec.Pools[a.Pool].Bridge != nativeidentity.DirCapsuleBridge {
			return Prepared{}, ErrPolicy
		}
		payload, err := protectedboot.Decode([]byte(userData))
		if err != nil {
			return Prepared{}, err
		}
		if _, err = protectedboot.CapsulePeer(payload.Mediation); err != nil {
			return Prepared{}, err
		}
	}
	p, err := policy.Compile(a, userData)
	p.capsuleLink = capsule
	if err != nil {
		return Prepared{}, err
	}
	var body map[string]json.RawMessage
	var config map[string]string
	if json.Unmarshal(p.Body(), &body) != nil || json.Unmarshal(body["config"], &config) != nil {
		return Prepared{}, ErrPolicy
	}
	config["user.garm-capacity.dir-allocation"] = original.Digest()
	if original.Staged() {
		delete(config, "user.user-data")
		p.stagedBootstrap = userData
	}
	body["config"], _ = json.Marshal(config)
	raw, err := json.Marshal(body)
	if err != nil {
		return Prepared{}, ErrPolicy
	}
	sum := sha256.Sum256(raw)
	p.body, p.digest = string(raw), hex.EncodeToString(sum[:])
	return p, nil
}

type DirNativeAction struct {
	phase, method, path, digest string
	body                        []byte
}

func (a DirNativeAction) Digest() string { return a.digest }

func GuardedDirAction(p Prepared, phase string) (DirNativeAction, error) {
	if !name(p.name) || !hash(p.digest) {
		return DirNativeAction{}, ErrNative
	}
	x := DirNativeAction{phase: phase, path: "/1.0/instances/" + p.name}
	switch phase {
	case "create":
		x.method, x.path, x.body = http.MethodPost, "/1.0/instances", p.Body()
	case "start":
		x.method, x.path, x.body = http.MethodPut, x.path+"/state", []byte(StartBody)
	case "stop":
		x.method, x.path, x.body = http.MethodPut, x.path+"/state", []byte(RetirementStopBody)
	case "delete":
		x.method = http.MethodDelete
	default:
		return DirNativeAction{}, ErrNative
	}
	x.digest = dirActionDigest(phase, x.method, x.path, p.digest, string(x.body))
	return x, nil
}

func dirActionDigest(phase, method, path, createBodySHA, body string) string {
	raw, _ := json.Marshal([]string{phase, method, path, createBodySHA, body})
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// GuardedDirStartDigest reconstructs the closed START action from the
// canonical CREATE body commitment and exact original name.
func GuardedDirStartDigest(originalName, createBodySHA string) string {
	if !name(originalName) || !hash(createBodySHA) {
		return ""
	}
	return dirActionDigest("start", http.MethodPut, "/1.0/instances/"+originalName+"/state", createBodySHA, StartBody)
}

type DirNativeResult struct {
	operation   Operation
	phase       string
	allocation  string
	incarnation string
}

func (r DirNativeResult) OperationID() string { return r.operation.ID() }
func (r DirNativeResult) Outcome() string     { return r.operation.Outcome() }
func (r DirNativeResult) Phase() string       { return r.phase }

func (c *GuardedDirClient) exactPrepared(p Prepared) bool {
	userData := p.stagedBootstrap
	if !c.daemon.Allocation.Staged() {
		userData = preparedUserData(p)
	}
	recompiled, err := c.Prepare(p.allocation, userData)
	return err == nil && recompiled.digest == p.digest && recompiled.body == p.body
}

func (c *GuardedDirClient) GuardedDirBootstrapDigest(p Prepared, pre nativeidentity.DirPreStart) string {
	if c == nil || !c.MatchesAllocation(pre.Allocation) || !c.exactPrepared(p) || p.Name() != pre.NativeName {
		return ""
	}
	return nativeidentity.DirBootstrapDispatch(pre, nativeidentity.Fingerprint([]byte(p.stagedBootstrap)))
}

type GuardedDirBootstrapFiles struct {
	files      BootstrapFiles
	original   string
	dispatch   string
	readBackAt time.Time
}

func (r GuardedDirBootstrapFiles) Attest(claim string, signer ed25519.PrivateKey) (nativeidentity.DirBootstrapReceiptEnvelope, error) {
	if !r.files.Valid() || !hash(r.original) || !hash(r.dispatch) || !hash(claim) ||
		r.readBackAt.IsZero() || len(signer) != ed25519.PrivateKeySize {
		return nativeidentity.DirBootstrapReceiptEnvelope{}, ErrNative
	}
	files := r.files.Digests()
	statement := nativeidentity.DirBootstrapReceipt{Version: nativeidentity.DirBootstrapReceiptVersion,
		PreStartSHA256: r.original, ClaimSHA256: claim, DispatchSHA256: r.dispatch,
		ManifestSHA256: files[0].SHA256, JITSHA256: files[1].SHA256, CompletedAt: r.readBackAt}
	raw, err := json.Marshal(statement)
	if err != nil {
		return nativeidentity.DirBootstrapReceiptEnvelope{}, ErrNative
	}
	signature := ed25519.Sign(signer, append([]byte(nativeidentity.DirBootstrapReceiptVersion+"\x00"), raw...))
	return nativeidentity.DirBootstrapReceiptEnvelope{Statement: statement, Signature: hex.EncodeToString(signature)}, nil
}

// DeliverGuardedDirBootstrap writes only through the private stopped guest
// file API. The caller first spends the writer-issued bootstrap batch claim.
func (c *GuardedDirClient) DeliverGuardedDirBootstrap(ctx context.Context, p Prepared, pre nativeidentity.DirPreStart,
	dispatch string) (GuardedDirBootstrapFiles, error) {
	if !hash(dispatch) || c.GuardedDirBootstrapDigest(p, pre) != dispatch {
		return GuardedDirBootstrapFiles{}, ErrNative
	}
	stopped := func() (string, error) {
		if c.scope(ctx) != nil || c.CheckDispatchAttachment(ctx, p.Name()) != nil {
			return "", ErrNative
		}
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name)
		if err != nil {
			return "", ErrNative
		}
		return parseStopped(raw, p)
	}
	files, err := c.transport.deliverBootstrap(ctx, p, pre.ResourceID, p.stagedBootstrap, stopped)
	if err != nil || !files.Valid() {
		return GuardedDirBootstrapFiles{}, ErrNative
	}
	return GuardedDirBootstrapFiles{files: files, original: pre.Digest(), dispatch: dispatch, readBackAt: time.Now().UTC()}, nil
}

// SubmitGuardedDir is called only after the external one-attempt owner guard
// has acknowledged a durable spend. The phase is confined to the compiled
// method, path and payload. Delete requires the original positive STOP.
func (c *GuardedDirClient) SubmitGuardedDir(ctx context.Context, p Prepared, action DirNativeAction, pre nativeidentity.DirPreStart,
	original nativeidentity.DirIncarnation, stop DirNativeResult) (DirNativeResult, error) {
	return c.submitGuardedDir(ctx, p, action, pre, original, stop, false, false)
}

// SubmitGuardedDirStart rechecks the retained bootstrap files on the original
// stopped instance through the pinned daemon before the one claimed START.
func (c *GuardedDirClient) SubmitGuardedDirStart(ctx context.Context, p Prepared, pre nativeidentity.DirPreStart,
	bootstrap []byte, owner ed25519.PublicKey) (DirNativeResult, error) {
	dispatch := c.GuardedDirBootstrapDigest(p, pre)
	claim := nativeidentity.DirBootstrapClaim(pre, dispatch)
	proof, err := nativeidentity.VerifyDirBootstrapReceipt(bootstrap, owner, pre, claim, dispatch, time.Now())
	if err != nil || c.scope(ctx) != nil {
		return DirNativeResult{}, ErrNative
	}
	for path, want := range map[string]string{protectedboot.ManifestPath: proof.ManifestSHA256, protectedboot.JITPath: proof.JITSHA256} {
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name)
		if err != nil {
			return DirNativeResult{}, ErrNative
		}
		resource, err := parseStopped(raw, p)
		if err != nil || resource != pre.ResourceID {
			return DirNativeResult{}, ErrNative
		}
		response, err := c.transport.fileRequest(ctx, p.name, http.MethodGet, path, nil)
		if err != nil {
			return DirNativeResult{}, ErrNative
		}
		body, err := io.ReadAll(io.LimitReader(response.Body, 1<<20+1))
		response.Body.Close()
		matches := err == nil && len(body) > 0 && len(body) <= 1<<20 && response.StatusCode == 200 &&
			rootFileHeaders(response.Header) && protectedboot.Hash(body) == want
		clear(body)
		if !matches {
			return DirNativeResult{}, ErrNative
		}
	}
	action, err := GuardedDirAction(p, "start")
	if err != nil {
		return DirNativeResult{}, err
	}
	return c.submitGuardedDir(ctx, p, action, pre, nativeidentity.DirIncarnation{}, DirNativeResult{}, true, false)
}

func (c *GuardedDirClient) submitGuardedDir(ctx context.Context, p Prepared, action DirNativeAction, pre nativeidentity.DirPreStart,
	original nativeidentity.DirIncarnation, stop DirNativeResult, stagedStart, stagedRetirement bool) (DirNativeResult, error) {
	if c == nil || !c.exactPrepared(p) {
		return DirNativeResult{}, ErrNative
	}
	a := c.daemon.Allocation
	// Staged runners need a separately claimed protected bootstrap before any
	// START. This path may prepare a stopped original while that phase is held.
	if a.Staged() {
		switch action.phase {
		case "create":
		case "start":
			if !stagedStart {
				return DirNativeResult{}, ErrNative
			}
		case "stop", "delete":
			if !stagedRetirement {
				return DirNativeResult{}, ErrNative
			}
		default:
			return DirNativeResult{}, ErrNative
		}
	}
	computed, err := GuardedDirAction(p, action.phase)
	if err != nil || computed.digest != action.digest || c.scope(ctx) != nil {
		return DirNativeResult{}, ErrNative
	}
	if action.phase != "create" {
		if !pre.Valid() || pre.Allocation != a {
			return DirNativeResult{}, ErrNative
		}
		expected := pre.ResourceID
		if action.phase != "start" {
			if !original.Valid() || original.PreStart != pre {
				return DirNativeResult{}, ErrNative
			}
			if action.phase == "delete" {
				if stop.phase != "stop" || stop.operation.Name() != p.Name() || stop.Outcome() != "succeeded" ||
					stop.allocation != a.Digest() || stop.incarnation != original.Digest() {
					return DirNativeResult{}, ErrNative
				}
				if current, err := c.ObserveGuardedDirOperation(ctx, stop); err != nil || current.Outcome() != "succeeded" {
					return DirNativeResult{}, ErrNative
				}
			}
		}
		raw, err := c.transport.read(ctx, "/1.0/instances/"+p.name)
		if err != nil {
			return DirNativeResult{}, ErrNative
		}
		resource, generation, err := parseInstanceFields(raw, p, action.phase == "stop")
		if err != nil || resource != expected || (action.phase != "start" && generation != original.RootGeneration) {
			return DirNativeResult{}, ErrNative
		}
	}
	if (action.phase == "create" || action.phase == "start") && c.CheckDispatchAttachment(ctx, p.Name()) != nil {
		return DirNativeResult{}, ErrNative
	}
	op, err := c.transport.submit(ctx, computed.method, computed.path, computed.body, p.name)
	if err != nil {
		return DirNativeResult{}, err
	}
	return DirNativeResult{operation: op, phase: action.phase, allocation: a.Digest(), incarnation: original.Digest()}, nil
}

func (c *GuardedDirClient) ObserveGuardedDirOperation(ctx context.Context, result DirNativeResult) (DirNativeResult, error) {
	if c == nil || result.allocation != c.daemon.Allocation.Digest() || c.scope(ctx) != nil {
		return DirNativeResult{}, ErrNative
	}
	operation, err := c.transport.ObserveOperation(ctx, result.operation)
	if err != nil {
		return DirNativeResult{}, err
	}
	result.operation = operation
	return result, nil
}

func (c *GuardedDirClient) MatchesAllocation(a nativeidentity.DirAllocation) bool {
	return c != nil && c.transport != nil && a.Valid() && c.daemon.Allocation == a
}

// GuardedDirRetirementDigest reconstructs a closed phase from the exact
// original CREATE body. No caller can supply a different path or payload.
func GuardedDirRetirementDigest(originalName, createBodySHA, phase string) string {
	if !name(originalName) || !hash(createBodySHA) {
		return ""
	}
	path := "/1.0/instances/" + originalName
	switch phase {
	case "stop":
		return dirActionDigest(phase, http.MethodPut, path+"/state", createBodySHA, RetirementStopBody)
	case "delete":
		return dirActionDigest(phase, http.MethodDelete, path, createBodySHA, "")
	}
	return ""
}
