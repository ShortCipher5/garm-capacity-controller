//go:build linux

package nativeapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const nativeReadTimeout = 5 * time.Second

// DirCapsuleAttachment is read from the independently authenticated guardian.
// It is cross-checked against actual kernel identities before any native use.
type DirCapsuleAttachment struct {
	AllocationSHA256 string `json:"allocation_sha256"`
	PID              int    `json:"pid"`
	UID              uint32 `json:"uid"`
	ExecutableUID    uint32 `json:"executable_uid"`
	NetworkInode     uint64 `json:"network_namespace_inode"`
	NativeSHA256     string `json:"native_sha256"`
	StageSHA256      string `json:"stage_sha256"`
	Runner           string `json:"runner"`
	RunnerID         int64  `json:"runner_id"`
	ExclusionPolicy  string `json:"exclusion_policy_sha256"`
	BrokerAddress    string `json:"broker_address"`
	CgroupPath       string `json:"cgroup_path"`
	EgressLive       bool   `json:"egress_live"`
}

type DirCapsuleBirth struct {
	Allocation    nativeidentity.DirAllocation
	StorageSource string
	LXCVersion    string
	CgroupPath    string
	// Journal is meaningful only to the enrolled owner. It is created once
	// and never reopened after a lost native acknowledgement.
	Journal    string
	Attachment DirCapsuleAttachment
	// Observe uses the pinned guardian transport, including the allocation.
	Observe       func(context.Context) (DirCapsuleAttachment, error)
	VerifyStorage func(context.Context) error
	VerifyCurrent func(context.Context) error
}

type guardedDirCapsule struct {
	spec       DirCapsuleBirth
	transport  *http.Transport
	directory  *os.File
	executable *os.File
}

func (c *guardedDirCapsule) matchesArtifacts(p Policy) bool {
	return c.spec.Attachment.NativeSHA256 == p.spec.NativeSHA256 && c.spec.Attachment.StageSHA256 == p.spec.LauncherSHA256
}

func (c *guardedDirCapsule) check(ctx context.Context, needsEgress bool) error {
	if ctx == nil || ctx.Err() != nil || c.spec.VerifyStorage(ctx) != nil {
		return ErrNative
	}
	current, err := c.spec.Observe(ctx)
	if err != nil || needsEgress && (!current.EgressLive || c.spec.VerifyCurrent(ctx) != nil) {
		return ErrNative
	}
	current.EgressLive = c.spec.Attachment.EgressLive
	// The live Daemon stays identical when its sole stock registration binds.
	current.Runner, current.RunnerID = c.spec.Attachment.Runner, c.spec.Attachment.RunnerID
	if current != c.spec.Attachment {
		return ErrNative
	}
	var ns unix.Stat_t
	if unix.Stat(fmt.Sprintf("/proc/%d/ns/net", current.PID), &ns) != nil || ns.Ino != current.NetworkInode {
		return ErrNative
	}
	return ctx.Err()
}

func (c *guardedDirCapsule) consume(phase, digest string) error {
	if !hash(digest) {
		return ErrNative
	}
	return writeCapsuleRecord(c.directory, phase, []byte(digest+"\n"))
}

func writeCapsuleRecord(directory *os.File, phase string, record []byte) error {
	fd, err := unix.Openat(int(directory.Fd()), phase, unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_WRONLY, 0600)
	if err != nil {
		return ErrNative
	}
	f := os.NewFile(uintptr(fd), phase)
	_, writeErr := f.Write(record)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil || directory.Sync() != nil {
		return ErrNative
	}
	return nil
}

// BirthGuardedDirCapsulePool uses the sole fresh guardian attachment. It
// never starts Incus or takes a native socket path from configuration.
func BirthGuardedDirCapsulePool(ctx context.Context, in DirCapsuleBirth, p Policy) (FreshGuardedDirPool, error) {
	var none FreshGuardedDirPool
	a, proof := in.Allocation, in.Attachment
	if ctx == nil || !a.Valid() || a.StorageLayout != nativeidentity.DirCapsuleLayout ||
		!proof.EgressLive || proof.AllocationSHA256 != a.Digest() || proof.PID <= 1 ||
		proof.UID == 0 || (proof.ExecutableUID != 0 && proof.ExecutableUID != proof.UID) ||
		proof.NetworkInode == 0 || !hash(proof.ExclusionPolicy) || proof.BrokerAddress == "" || (proof.RunnerID != 0 || proof.Runner != "") && (proof.RunnerID <= 0 || !name(proof.Runner)) ||
		!validNativeDriverVersion(in.LXCVersion) || in.VerifyStorage == nil || in.VerifyCurrent == nil || in.Observe == nil ||
		!filepath.IsAbs(in.Journal) || filepath.Clean(in.Journal) != in.Journal ||
		!filepath.IsAbs(in.StorageSource) || filepath.Clean(in.StorageSource) != in.StorageSource ||
		p.spec.Version != GuardedDirPolicyVersion || p.Digest() != a.PolicyDigest ||
		p.spec.Pools[a.GARMPoolID].Bridge != nativeidentity.DirCapsuleBridge ||
		!strings.HasPrefix(in.CgroupPath, "/sys/fs/cgroup/") || filepath.Clean(in.CgroupPath) != in.CgroupPath ||
		filepath.Dir(proof.CgroupPath) != in.CgroupPath || !strings.HasSuffix(proof.CgroupPath, ".scope") {
		return none, ErrNative
	}
	c := &guardedDirCapsule{spec: in}
	if !c.matchesArtifacts(p) || c.check(ctx, true) != nil {
		return none, ErrNative
	}
	socket := fmt.Sprintf("/proc/%d/root/var/lib/garm-dir-capsule/incus/unix.socket", proof.PID)
	file, executable, err := pinDirDaemonExecutable(ctx, proof.PID, proof.ExecutableUID, proof.NativeSHA256)
	if err != nil {
		return none, err
	}
	success := false
	defer func() {
		if !success {
			file.Close()
		}
	}()
	c.executable = file
	c.transport = &http.Transport{DisableKeepAlives: true, ResponseHeaderTimeout: nativeReadTimeout}
	c.transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		if c.check(ctx, false) != nil || !matchesDirDaemonExecutable(proof.PID, proof.ExecutableUID, executable) {
			return nil, ErrNative
		}
		dialer := net.Dialer{Timeout: nativeReadTimeout}
		connection, err := dialer.DialContext(ctx, "unix", socket)
		if err != nil {
			return nil, err
		}
		raw, err := connection.(*net.UnixConn).SyscallConn()
		if err != nil {
			connection.Close()
			return nil, err
		}
		var peer *unix.Ucred
		err = raw.Control(func(fd uintptr) { peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		if err != nil || peer == nil || peer.Uid != proof.UID || int(peer.Pid) != proof.PID ||
			!matchesDirDaemonExecutable(proof.PID, proof.ExecutableUID, executable) || c.check(ctx, false) != nil {
			connection.Close()
			return nil, ErrNative
		}
		return connection, nil
	}
	parent, err := unix.Openat2(unix.AT_FDCWD, filepath.Dir(in.Journal), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return none, err
	}
	defer unix.Close(parent)
	base := filepath.Base(in.Journal)
	var st unix.Stat_t
	if unix.Fstat(parent, &st) != nil || st.Uid != 0 || st.Mode&0022 != 0 ||
		unix.Mkdirat(parent, base, 0700) != nil || unix.Fsync(parent) != nil {
		return none, ErrNative
	}
	dirFD, err := unix.Openat(parent, base, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return none, err
	}
	dir := os.NewFile(uintptr(dirFD), base)
	// The owner directory is private and never reopened. Retain its fd through
	// pool creation, image import and attachment.
	c.directory = dir
	spec := GuardedDirBirthSpec{Pool: a.NativePool, Source: nativeidentity.DirCapsulePoolSource, LXCVersion: in.LXCVersion, allocation: a,
		Verify: func(ctx context.Context) error { return c.check(ctx, true) }}
	id, err := birthGuardedDirPool(ctx, c.transport, a.DomainID, func(commitment string) error {
		return c.consume("pool", commitment)
	}, spec)
	if err != nil {
		dir.Close()
		return none, err
	}
	success = true
	return FreshGuardedDirPool{capsule: c, spec: spec, identity: id, attached: &atomic.Bool{}, imageReady: &atomic.Bool{}}, nil
}

func (c *guardedDirCapsule) attach(ctx context.Context, a nativeidentity.DirAllocation, p Policy, spec GuardedDirBirthSpec) (*GuardedDirClient, error) {
	if c.spec.Allocation != a {
		return nil, ErrNative
	}
	proof := c.spec.Attachment
	fd, err := unix.PidfdOpen(proof.PID, 0)
	if err != nil {
		return nil, err
	}
	out := &GuardedDirClient{pidfd: fd, capsuleBroker: proof.BrokerAddress, capsuleJournal: c.directory,
		capsuleShutdown: func(commitment string) error { return c.consume("shutdown", commitment) }, daemon: GuardedDirDaemon{PID: proof.PID, LXCVersion: spec.LXCVersion,
			PoolSource: spec.Source, StorageSource: c.spec.StorageSource, CgroupRoot: proof.CgroupPath, Allocation: a,
			OwnerBoundary: func(ctx context.Context) error { return c.check(ctx, false) }}}
	out.transport = &Client{policy: p, http: &http.Client{Transport: guardedDirBirthTransport{c.transport, func(ctx context.Context) bool {
		return out.peerAlive()
	}}, Timeout: nativeReadTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}}
	out.attachmentLive = func(ctx context.Context, name string) error {
		if c.check(ctx, true) != nil {
			return ErrNative
		}
		current, err := c.spec.Observe(ctx)
		if err != nil || !current.EgressLive || current.Runner != name || current.RunnerID <= 0 {
			return ErrNative
		}
		return nil
	}
	if out.scope(ctx) != nil {
		out.Close()
		return nil, ErrNative
	}
	return out, nil
}

// WithdrawCapsuleExport requests the supported Incus shutdown once, after
// the writer has retained the original DELETE and kernel termination proof.
// The old daemon's pidfd is the readback. This is not storage release proof:
// the independent custodian still has to verify and withdraw the loop.
func (c *GuardedDirClient) WithdrawCapsuleExport(ctx context.Context, terminal DirProcessTerminal, head writeranchor.Head, signer ed25519.PrivateKey) error {
	if c == nil || c.capsuleJournal == nil || !validExitHead(head) || len(signer) != ed25519.PrivateKeySize {
		return ErrNative
	}
	return c.withdrawCapsuleExport(ctx, terminal, func() error {
		return retainCapsuleExit(c.capsuleJournal, terminal, head, signer)
	})
}

func (c *GuardedDirClient) withdrawCapsuleExport(ctx context.Context, terminal DirProcessTerminal, retain func() error) error {
	if c == nil || c.capsuleShutdown == nil || ctx == nil || ctx.Err() != nil || retain == nil ||
		!terminal.original.Valid() || !c.MatchesAllocation(terminal.original.PreStart.Allocation) {
		return ErrNative
	}
	c.shutdownMu.Lock()
	defer c.shutdownMu.Unlock()
	commitment := terminal.retained().TerminalRecord()
	if c.shutdownTerminal != "" && c.shutdownTerminal != commitment {
		return ErrNative
	}
	if c.shutdownTerminal == "" {
		if c.scope(ctx) != nil {
			return ErrNative
		}
		raw, err := c.transport.read(ctx, "/1.0/instances")
		metadata, parseErr := object(raw)
		if err != nil || parseErr != nil || !emptyResourceList(raw) ||
			!bytes.HasPrefix(bytes.TrimSpace(metadata["metadata"]), []byte("[")) || c.scope(ctx) != nil {
			return ErrNative
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, "http://native.invalid/internal/shutdown?force=false", nil)
		if err != nil || c.capsuleShutdown(commitment) != nil {
			return ErrNative
		}
		c.shutdownTerminal = commitment
		// When the daemon exits it can close the socket before returning.
		// Readback below checks the exact held process, even on lost ACK.
		if response, err := c.transport.http.Do(req); err == nil {
			response.Body.Close()
		}
	}
	tick := time.NewTicker(100 * time.Millisecond)
	defer tick.Stop()
	for ctx.Err() == nil {
		c.mu.Lock()
		fds := []unix.PollFd{{Fd: int32(c.pidfd), Events: unix.POLLIN}}
		n, err := unix.Poll(fds, 0)
		pfd := c.pidfd
		c.mu.Unlock()
		if err != nil || pfd < 0 {
			return ErrNative
		}
		if n == 1 && fds[0].Revents&unix.POLLIN != 0 {
			// Lease and physical retirement still come from the independent
			// custodian. The pidfd only proves that this daemon ended.
			return retain()
		}
		select {
		case <-ctx.Done():
		case <-tick.C:
		}
	}
	return ErrNative
}
