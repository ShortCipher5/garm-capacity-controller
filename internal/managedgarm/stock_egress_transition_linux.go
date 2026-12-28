//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// StockEgressPolicyTransition permits exactly one staged stock-only policy to
// approved active role policy change in the same independently observed
// private namespace. A durable exclusive claim keyed by the old generation
// fences retries; no automatic rollback or successor approval is inferred.
type StockEgressPolicyTransition struct {
	Old                StockEgressBinding `json:"old"`
	New                StockEgressConfig  `json:"new"`
	ExpectedTransition string             `json:"expected_transition,omitempty"`
}

func (t StockEgressPolicyTransition) validate() error {
	old, next := t.Old.Config, t.New
	if old.validate() != nil || next.validate() != nil || !digest.MatchString(old.ExpectedGeneration) || !digest.MatchString(t.Old.ExpectedListener) || next.ExpectedGeneration != "" || old.WriterEndpoint != "" || old.OwnerAEndpoint != "" || old.OwnerBEndpoint != "" || old.IngressPeer != "" || next.WriterEndpoint == "" || next.ExpiresAt != old.ExpiresAt {
		return ErrBoundary
	}
	// No other configuration, identity, route, destination or expiry can be
	// changed in this transition; owner routes and ingress are fixed roles.
	old.ExpectedGeneration = ""
	next.WriterEndpoint = ""
	next.OwnerAEndpoint = ""
	next.OwnerBEndpoint = ""
	next.IngressPeer = ""
	if old != next {
		return ErrBoundary
	}
	return nil
}
func observedStockPolicy(ctx context.Context, c StockEgressConfig, o Observation) ([]byte, error) {
	if stockObserveInternalBridge(ctx, c, false) != nil {
		return nil, ErrBoundary
	}
	raw, e := readStockNamespaceCommand(ctx, o, "/usr/sbin/nft", "-j", "-n", "-y", "-s", "list", "ruleset")
	if e != nil || stockFirewallPolicy(raw, c) != nil {
		return nil, ErrBoundary
	}
	return raw, nil
}
func observeStockPolicyTransition(ctx context.Context, t StockEgressPolicyTransition) (Observation, []byte, string, error) {
	fail := func() (Observation, []byte, string, error) { return Observation{}, nil, "", ErrBoundary }
	if ctx == nil || t.validate() != nil {
		return fail()
	}
	listener, e := ObserveStockEgressListener(ctx, t.Old)
	if e != nil || listener != t.Old.ExpectedListener {
		return fail()
	}
	o, e := Observe(ctx, t.Old.Config.Boundary)
	if e != nil {
		return fail()
	}
	g, e := stockEgressGeneration(ctx, t.Old.Config, o)
	if e != nil || g != t.Old.Config.ExpectedGeneration {
		return fail()
	}
	raw, e := observedStockPolicy(ctx, t.Old.Config, o)
	if e != nil {
		return fail()
	}
	after, e := Observe(ctx, t.Old.Config.Boundary)
	if e != nil || !samePassthroughGeneration(o, after) {
		return fail()
	}
	next, _ := json.Marshal(t.New)
	pin := fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("stock-egress-role-transition/v1\x00%s\x00%s\x00%x\x00%x", g, listener, sha256.Sum256(raw), sha256.Sum256(next)))))
	return after, raw, pin, nil
}

// ObserveStockEgressPolicyTransition is read-only, requires running old relay,
// and produces the independent review digest; never use an inferred receipt.
func ObserveStockEgressPolicyTransition(ctx context.Context, t StockEgressPolicyTransition) (string, error) {
	if t.ExpectedTransition != "" {
		return "", ErrBoundary
	}
	_, _, pin, e := observeStockPolicyTransition(ctx, t)
	return pin, e
}

// The root-owned deployment directory is the lock object. This serializes
// startup's claim-absence check and listener bind with transition's exact old
// listener re-observation and durable exclusive claim. Nonblocking lock
// contention is a refusal, never a reason to bypass the claim.
func stockEgressStartupLock(dir string) (*os.File, error) {
	if rootControlledAncestors(dir) != nil {
		return nil, ErrBoundary
	}
	before, e := os.Lstat(dir)
	if e != nil || !before.IsDir() || before.Mode().Perm()&0077 != 0 {
		return nil, ErrBoundary
	}
	f, e := os.Open(dir)
	if e != nil {
		return nil, ErrBoundary
	}
	after, e := f.Stat()
	if e != nil || !os.SameFile(before, after) || unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		f.Close()
		return nil, ErrBoundary
	}
	return f, nil
}
func stockEgressClaimPath(dir, generation string) (string, error) {
	if !digest.MatchString(generation) || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", ErrBoundary
	}
	return filepath.Join(dir, "stock-egress-transition-"+generation), nil
}

// An entry of ANY type consumes the generation. Lstat prevents a dangling
// symlink, malformed file, partial claim or directory from being treated as
// absent. Only ENOENT is safe to start; the incumbent does not monitor this
// guard, so the transition can terminate it intentionally after claiming.
func stockEgressClaimAbsent(dir, generation string) error {
	p, e := stockEgressClaimPath(dir, generation)
	if e != nil {
		return e
	}
	if _, e = os.Lstat(p); !os.IsNotExist(e) {
		return ErrBoundary
	}
	return nil
}
func claimStockPolicyTransition(ctx context.Context, t StockEgressPolicyTransition) error {
	dir := t.Old.Config.Boundary.AdminSecretDirectory
	if !digest.MatchString(t.ExpectedTransition) {
		return ErrBoundary
	}
	lock, e := stockEgressStartupLock(dir)
	if e != nil {
		return ErrBoundary
	}
	defer lock.Close()
	if stockEgressClaimAbsent(dir, t.Old.Config.ExpectedGeneration) != nil {
		return ErrBoundary
	}
	// A concurrent restart that won the startup lock will have a different
	// listener identity; do not consume the old generation for that successor.
	listener, e := ObserveStockEgressListener(ctx, t.Old)
	if e != nil || listener != t.Old.ExpectedListener {
		return ErrBoundary
	}
	name, e := stockEgressClaimPath(dir, t.Old.Config.ExpectedGeneration)
	if e != nil || exclusiveFile(name, []byte(t.ExpectedTransition+"\n"), 0) != nil {
		return ErrBoundary
	}
	if lock.Sync() != nil {
		return ErrBoundary
	}
	return nil
}
func waitRelayExit(ctx context.Context, pidfd int) error {
	for ctx.Err() == nil {
		p := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		n, e := unix.Poll(p, 100)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return ErrBoundary
		}
		if n > 0 {
			if p[0].Revents&unix.POLLIN != 0 {
				return nil
			}
			return ErrBoundary
		}
	}
	return ErrBoundary
}

// ApplyStockEgressPolicyTransition is a separately authorized disposable-only
// operation. Stops the old relay first using its authenticated pidfd, reserves
// its exact port to prevent a competing successor, then replaces the already
// inspected ruleset atomically in the pinned namespace. All other root/host
// state is untouched. A failed claim is terminal until independently reviewed.
func ApplyStockEgressPolicyTransition(ctx context.Context, t StockEgressPolicyTransition) error {
	if ctx == nil || os.Geteuid() != 0 || t.validate() != nil || !digest.MatchString(t.ExpectedTransition) || t.Old.RelayPID == os.Getpid() || !stockInspectionExecutable("/usr/bin/nsenter") || !stockInspectionExecutable("/usr/sbin/nft") {
		return ErrBoundary
	}
	expiry, _ := t.Old.Config.expiry()
	ctx, stop := context.WithDeadline(ctx, expiry)
	defer stop()
	ctx, short := context.WithTimeout(ctx, 20*time.Second)
	defer short()
	pidfd, e := unix.PidfdOpen(t.Old.RelayPID, 0)
	if e != nil {
		return ErrBoundary
	}
	defer unix.Close(pidfd)
	// Exact live listener binding is rechecked after opening pidfd to prevent
	// signalling an aliased PID; claim occurs before any side effect.
	o, raw, pin, e := observeStockPolicyTransition(ctx, t)
	if e != nil || pin != t.ExpectedTransition || claimStockPolicyTransition(ctx, t) != nil {
		return ErrBoundary
	}
	listener, e := ObserveStockEgressListener(ctx, t.Old)
	if e != nil || listener != t.Old.ExpectedListener {
		return ErrBoundary
	}
	if unix.PidfdSendSignal(pidfd, unix.SIGTERM, nil, 0) != nil || waitRelayExit(ctx, pidfd) != nil {
		return ErrBoundary
	}
	reserve, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", t.Old.Config.Listen)
	if e != nil {
		return ErrBoundary
	}
	defer reserve.Close()
	// No newly chosen namespace or inferred policy: old generation and exact
	// old bytes must still match after the relay has exited.
	current, e := Observe(ctx, t.Old.Config.Boundary)
	if e != nil || !samePassthroughGeneration(o, current) {
		return ErrBoundary
	}
	actual, e := observedStockPolicy(ctx, t.Old.Config, current)
	if e != nil || !bytes.Equal(raw, actual) {
		return ErrBoundary
	}
	g, e := stockEgressGeneration(ctx, t.Old.Config, current)
	if e != nil || g != t.Old.Config.ExpectedGeneration {
		return ErrBoundary
	}
	fresh, e := Observe(ctx, t.Old.Config.Boundary)
	if e != nil || !samePassthroughGeneration(current, fresh) {
		return ErrBoundary
	}
	f, e := fresh.OpenNetworkNamespace()
	if e != nil {
		return ErrBoundary
	}
	defer f.Close()
	actual, e = observedStockPolicy(ctx, t.Old.Config, fresh)
	if e != nil || !bytes.Equal(raw, actual) || ctx.Err() != nil {
		return ErrBoundary
	}
	script, e := stockFirewallScript(t.New)
	if e != nil {
		return ErrBoundary
	}
	cmd := exec.CommandContext(ctx, "/usr/bin/nsenter", "--net=/proc/self/fd/3", "--", "/usr/sbin/nft", "-f", "-")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(script)
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	if cmd.Run() != nil {
		return ErrBoundary
	}
	after, e := Observe(ctx, t.New.Boundary)
	if e != nil || !samePassthroughGeneration(fresh, after) {
		return ErrBoundary
	}
	newPin, e := stockEgressGeneration(ctx, t.New, after)
	if e != nil || newPin == t.Old.Config.ExpectedGeneration {
		return ErrBoundary
	}
	// No output implies successor authority. Root must separately observe and
	// approve the actual new ruleset/generation and start a new bound relay.
	return nil
}
