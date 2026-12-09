//go:build linux

package dircapsule

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirintake"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeids"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

type Config struct {
	Host                  HostSpec                            `json:"capsule"`
	RuntimeManifest       string                              `json:"runtime_manifest"`
	RuntimeManifestSHA256 string                              `json:"runtime_manifest_sha256"`
	Allocation            nativeidentity.DirAllocation        `json:"allocation"`
	Paths                 remotedisktelemetry.GuardedDirPaths `json:"paths"`
	LXCVersion            string                              `json:"lxc_version"`
	RunnerID              int64                               `json:"runner_id"`
	RunnerName            string                              `json:"runner_name"`
	LeaseID               string                              `json:"lease_id"`
	RelayAddress          string                              `json:"relay_address"`
	FenceEndpoint         string                              `json:"generation_fence_endpoint"`
	FenceSPKI             string                              `json:"generation_fence_spki_sha256"`
	RelaySPKI             string                              `json:"relay_spki_sha256"`
}

type authority struct {
	mu      sync.Mutex
	pin     dirintake.ContinuityPin
	binding dirintake.ContinuityBinding
	key     ed25519.PrivateKey
	start   time.Time
	closed  bool
	live    func(context.Context) bool
	now     func() time.Time
}

// Pin commits the proof to the enrolled allocation, boot, owner, runtime
// image, namespace launch recipe, stock numeric runner and fixed TLS relay.
func (c Config) Pin(key ed25519.PublicKey) dirintake.ContinuityPin {
	raw, _ := json.Marshal(c)
	digest := sha256.Sum256(append([]byte("garm-paused-dir-capsule/v1\x00"), raw...))
	return dirintake.ContinuityPin{PublicKeyHex: hex.EncodeToString(key), LeaseID: c.LeaseID, EnforcementSHA256: hex.EncodeToString(digest[:])}
}

func (a *authority) read(ctx context.Context, req dirintake.ContinuityRequest) (dirintake.ContinuityEnvelope, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fail := func() (dirintake.ContinuityEnvelope, error) {
		return dirintake.ContinuityEnvelope{}, dirintake.ErrContinuityBroken
	}
	if ctx.Err() != nil || a.closed || req.Binding != a.binding || req.LeaseID != a.pin.LeaseID ||
		req.EnforcementSHA256 != a.pin.EnforcementSHA256 || !digest(req.Challenge) || a.start.IsZero() {
		return fail()
	}
	// Bound the claim by the earlier instant. Liveness may change between
	// observing the boundary and signing the reply.
	now := a.now()
	if !a.live(ctx) {
		a.closed = true
		return fail()
	}
	elapsed := now.Sub(a.start)
	// Detect wall-clock steps/suspend. The interval is established from the
	// guardian's retained monotonic history, never from timestamps supplied by
	// a caller. A restart may not reconstruct it from the journal.
	if elapsed < 0 || now.UTC().Sub(a.start.UTC())-elapsed > 250*time.Millisecond ||
		now.UTC().Sub(a.start.UTC())-elapsed < -250*time.Millisecond {
		a.closed = true
		return fail()
	}
	through := now.UTC()
	if ctx.Err() != nil || through.Before(req.MustCoverThrough) {
		return fail()
	}
	statement := dirintake.ContinuityStatement{
		Version: dirintake.ContinuityProofVersion, Mechanism: dirintake.ContinuityMechanism,
		Request: req, StartedAt: a.start.UTC(), ContinuousThrough: through,
		ObservedAt: through, ExpiresAt: through.Add(5 * time.Second),
	}
	raw, err := json.Marshal(statement)
	if err != nil {
		return fail()
	}
	sig := ed25519.Sign(a.key, append([]byte("garm-dir-egress-continuity-sign/v2\x00"), raw...))
	return dirintake.ContinuityEnvelope{Statement: statement, SignatureHex: hex.EncodeToString(sig)}, nil
}

func bootID() string {
	b, _ := os.ReadFile("/proc/sys/kernel/random/boot_id")
	return strings.TrimSpace(string(b))
}

func checkRuntime(ctx context.Context, config Config) error {
	h := config.Host
	if managedgarm.ValidateSupervisorFilePath(h.RuntimeRoot) != nil {
		return fmt.Errorf("verify approved read-only ext4 runtime and manifest: %w", ErrAttachment)
	}
	m, err := nativeimage.CheckMountedDirCapsuleRuntime(ctx, h.RuntimeRoot, config.RuntimeManifest, config.RuntimeManifestSHA256)
	if err != nil || m.Files[nativeimage.DirCapsuleStage].SHA256 != h.StageSHA256 ||
		m.Files[strings.TrimPrefix(NativePath, "/")].SHA256 != h.NativeSHA256 || m.LXCVersion != config.LXCVersion {
		return ErrAttachment
	}
	return nil
}

func checkStock(ctx context.Context, c Config, stock stockidentity.Configuration) error {
	if stock.ManagedServerKeyPin == "" || stock.ManagedControllerID != c.Allocation.Controller ||
		stock.Pool != c.Allocation.GARMPoolID {
		return ErrAttachment
	}
	observation, err := stockidentity.ObserveInstance(ctx, stock, c.RunnerName)
	facts := observation.Facts()
	if err != nil || !observation.Valid() || facts.AgentID != c.RunnerID || facts.Repository != c.Allocation.RepositoryID {
		return fmt.Errorf("authenticate pending stock runner in the exact repo and pool: %w", ErrAttachment)
	}
	return nil
}

func openJournal(root, allocation, lease string) (string, error) {
	if !digest(allocation) || !digest(lease) {
		return "", ErrAttachment
	}
	if err := writeRecord(root, "lease-"+lease, allocation); err != nil {
		return "", fmt.Errorf("reserve original egress lease: %w", err)
	}
	dir := filepath.Join(root, "allocation-"+allocation)
	if err := os.Mkdir(dir, 0700); err != nil {
		return "", fmt.Errorf("consume one egress birth for allocation: %w", err)
	}
	return dir, syncDir(root)
}

func rootDirectory(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0
}

type Inputs struct {
	Stock       stockidentity.Configuration
	StateRoot   string
	IDs         string
	Signer      ed25519.PrivateKey
	ProofTLS    *tls.Config
	ProofListen string
	BrokerSPKI  string
	WriterSPKI  string
	FenceTLS    *tls.Config
	RelayTLS    *tls.Config
}

// Serve starts the real disposable capsule and the separate read-only v2
// authority. No resumed birth or cookie from disk can mint a live lease.
func Serve(ctx context.Context, config Config, in Inputs) error {
	a := config.Allocation
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !a.Valid() || !a.Staged() || a.BootID != bootID() ||
		len(in.Signer) != ed25519.PrivateKeySize || config.Host.BrokerAddress() == "" ||
		config.RunnerID <= 0 || config.RunnerName == "" ||
		managedgarm.ValidateSupervisorFilePath(in.StateRoot) != nil || !rootDirectory(in.StateRoot) {
		return ErrAttachment
	}
	pin := config.Pin(in.Signer.Public().(ed25519.PublicKey))
	if !pin.Valid() ||
		config.RelaySPKI == dirintake.TLSServerPin(in.ProofTLS) ||
		dirintake.TLSServerPin(in.RelayTLS) == dirintake.TLSServerPin(in.ProofTLS) {
		return ErrAttachment
	}
	relayDialer, err := dirintake.NewBrokerRelayDialer(config.RelayAddress, in.RelayTLS, config.RelaySPKI)
	if err != nil {
		return err
	}
	fence, err := dirfence.NewClient(config.FenceEndpoint, config.FenceSPKI, in.FenceTLS)
	if err != nil {
		return err
	}
	defer fence.Close()
	checkGeneration := func(ctx context.Context) error {
		check, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		return fence.VerifyCurrent(check, a)
	}
	if err := checkGeneration(ctx); err != nil {
		return fmt.Errorf("verify original independently fenced owner generation: %w", err)
	}
	proof := &authority{pin: pin, binding: dirintake.BindContinuity(a, config.RunnerID, config.RunnerName), key: in.Signer, now: time.Now}
	server, err := dirintake.NewContinuityReadServer(in.ProofListen, in.ProofTLS, in.BrokerSPKI, in.WriterSPKI, proof.read)
	if err != nil {
		return err
	}
	if err := checkRuntime(ctx, config); err != nil {
		return err
	}
	if _, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, a, config.Paths); err != nil {
		return fmt.Errorf("verify original protected ext4 allocation: %w", err)
	}
	if err := checkStock(ctx, config, in.Stock); err != nil {
		return err
	}
	checkRelay, cancel := context.WithTimeout(ctx, 5*time.Second)
	broker, err := relayDialer.DialContext(checkRelay, "tcp", config.RelayAddress)
	cancel()
	if err != nil {
		return fmt.Errorf("authenticate fixed broker relay before capsule release: %w", err)
	}
	broker.Close()
	dir, err := openJournal(in.StateRoot, a.RequestKey, pin.LeaseID)
	if err != nil {
		return err
	}
	if err := writeRecord(dir, "enrollment.json", struct {
		Pin     dirintake.ContinuityPin     `json:"pin"`
		Binding dirintake.ContinuityBinding `json:"binding"`
	}{pin, proof.binding}); err != nil {
		return err
	}
	reservation, err := nativeids.Reserve(in.IDs)
	if err != nil {
		return fmt.Errorf("reserve non-host UID/GID range: %w", err)
	}
	capsule, err := launchPaused(ctx, config.Host, dir, config.Paths.SourceDirectory, reservation)
	if err != nil {
		return err
	}
	defer capsule.close()
	relayCtx, closePath := context.WithCancel(ctx)
	defer closePath()
	relay := startRelay(relayCtx, capsule.listener, func(ctx context.Context) (net.Conn, error) {
		stream, err := relayDialer.DialContext(ctx, "tcp", config.RelayAddress)
		if err != nil {
			closePath()
		}
		return stream, err
	})
	defer relay.close()
	if _, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, a, config.Paths); err != nil {
		return fmt.Errorf("reverify original protected ext4 allocation before release: %w", err)
	}
	if err := capsule.checkExt4Export(a.SourceDirectory); err != nil {
		return fmt.Errorf("verify original ext4 device and inode inside the paused capsule: %w", err)
	}
	if relay.ctx.Err() != nil || capsule.networkInode() == 0 || checkGeneration(ctx) != nil {
		return ErrAttachment
	}
	proof.start = time.Now()
	if err := writeRecord(dir, "attachment.json", struct {
		PID       int       `json:"paused_pid"`
		StartedAt time.Time `json:"started_at"`
		Namespace uint64    `json:"network_namespace_inode"`
	}{capsule.pid, proof.start.UTC(), capsule.networkInode()}); err != nil {
		return err
	}
	if err := capsule.release(); err != nil {
		return fmt.Errorf("release paused capsule once: %w", err)
	}
	if err := capsule.waitNative(ctx, config); err != nil {
		return err
	}
	proof.live = func(readCtx context.Context) bool {
		return checkGeneration(readCtx) == nil && capsule.alive() && bootID() == a.BootID &&
			capsule.sameNetworkNamespace() && relay.ctx.Err() == nil
	}
	exited := make(chan error, 1)
	go func() { exited <- server.ListenAndServeTLS("", "") }()
	defer func() {
		proof.mu.Lock()
		proof.closed = true
		proof.mu.Unlock()
		server.Close()
	}()
	select {
	case err := <-exited:
		return err
	case <-capsule.exited:
		return ErrAttachment
	case <-relay.done:
		return ErrAttachment
	case <-ctx.Done():
		return nil
	}
}
