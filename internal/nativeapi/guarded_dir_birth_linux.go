//go:build linux

package nativeapi

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedomain"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

type GuardedDirBirthSpec struct {
	Pool       string
	Source     string
	LXCVersion string
	allocation nativeidentity.DirAllocation
	// Verify must check both the commissioned execution boundary and the exact
	// protected ext4 mount. A digest or signed enrollment alone is insufficient.
	Verify func(context.Context) error
}

type FreshGuardedDirPool struct {
	domain     *nativedomain.Domain
	capsule    *guardedDirCapsule
	spec       GuardedDirBirthSpec
	identity   Identity
	attached   *atomic.Bool
	imageReady *atomic.Bool
}

func (f FreshGuardedDirPool) Close() {
	if f.capsule != nil {
		f.capsule.directory.Close()
		f.capsule.executable.Close()
		f.capsule.transport.CloseIdleConnections()
	}
}

func (f FreshGuardedDirPool) Identity() Identity { return f.identity }

// BirthGuardedDirPool refuses preexisting native instances or pools, consumes
// the fresh domain's sole pool intent, and issues one fixed POST. The domain
// and intent remain retained if the result is ambiguous.
func BirthGuardedDirPool(ctx context.Context, domain *nativedomain.Domain, spec GuardedDirBirthSpec) (FreshGuardedDirPool, error) {
	var none FreshGuardedDirPool
	if ctx == nil || domain == nil || !name(spec.Pool) || !validNativeDriverVersion(spec.LXCVersion) ||
		!filepath.IsAbs(spec.Source) || filepath.Clean(spec.Source) != spec.Source || spec.Source == "/" ||
		spec.Verify == nil || spec.Verify(ctx) != nil || domain.ClaimClient() != nil {
		return none, ErrNative
	}
	id, err := birthGuardedDirPool(ctx, domain, domain.Birth().ID, domain.ConsumeDirPoolBirth, spec)
	if err != nil {
		return none, err
	}
	return FreshGuardedDirPool{domain: domain, spec: spec, identity: id, attached: &atomic.Bool{}, imageReady: &atomic.Bool{}}, nil
}

func birthGuardedDirPool(ctx context.Context, transport http.RoundTripper, domain string, consume func(string) error, spec GuardedDirBirthSpec) (Identity, error) {
	var none Identity
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}

	read := func(path string) ([]byte, error) {
		raw, response, err := resourceExchange(ctx, client, http.MethodGet, path, "")
		if err != nil || response.StatusCode != http.StatusOK {
			return nil, ErrNative
		}
		return raw, nil
	}
	checkIdentity := func() (Identity, error) {
		raw, err := read("/1.0")
		if err != nil || !protectedStartupListenersEmpty(raw) {
			return Identity{}, ErrNative
		}
		id, err := parsePinnedIncusIdentity(raw, domain, time.Now().UTC(), GuardedDirNativeVersion, spec.LXCVersion, "default")
		if err != nil || spec.allocation.Valid() && (id.ServerKey() != spec.allocation.NativeServerKey ||
			id.Origin() != spec.allocation.NativeOrigin || id.Scope() != spec.allocation.NativeScope) {
			return Identity{}, ErrNative
		}
		return id, nil
	}
	id, err := checkIdentity()
	if err != nil {
		return none, err
	}
	for _, path := range []string{"/1.0/instances", "/1.0/storage-pools"} {
		raw, err := read(path)
		object, objectErr := object(raw)
		if err != nil || objectErr != nil || !emptyResourceList(raw) || !bytes.HasPrefix(bytes.TrimSpace(object["metadata"]), []byte("[")) {
			return none, ErrNative
		}
	}
	body, err := json.Marshal(struct {
		Name   string            `json:"name"`
		Driver string            `json:"driver"`
		Config map[string]string `json:"config"`
	}{spec.Pool, "dir", map[string]string{"source": spec.Source}})
	if err != nil || spec.Verify(ctx) != nil ||
		consume(nativeidentity.Fingerprint(append([]byte(domain+"\x00"), body...))) != nil {
		return none, ErrNative
	}
	if spec.Verify(ctx) != nil {
		return none, ErrNative
	}
	_, response, err := resourceExchange(ctx, client, http.MethodPost, "/1.0/storage-pools", string(body))
	if err != nil || response.StatusCode != http.StatusCreated || len(response.Header.Values("Location")) != 1 || response.Header.Get("Location") != "/1.0/storage-pools/"+spec.Pool {
		return none, ErrNative
	}
	raw, err := read("/1.0/storage-pools")
	pools, listErr := resourceList(raw)
	if err != nil || listErr != nil || len(pools) != 1 || pools[0] != "/1.0/storage-pools/"+spec.Pool {
		return none, ErrNative
	}
	raw, err = read("/1.0/storage-pools/" + spec.Pool)
	if err != nil || !guardedDirPoolMatches(raw, spec.Pool, spec.Source) {
		return none, ErrNative
	}
	again, err := checkIdentity()
	if err != nil || again.ServerKey() != id.ServerKey() || again.Origin() != id.Origin() || again.Scope() != id.Scope() ||
		again.ServerName() != id.ServerName() || spec.Verify(ctx) != nil {
		return none, ErrNative
	}
	return again, nil
}

// BootstrapRunnerImage imports the one approved local image into the
// authenticated, fresh private daemon. It cannot reuse an existing upload.
func (f FreshGuardedDirPool) BootstrapRunnerImage(ctx context.Context, a nativeidentity.DirAllocation, p Policy, images *RunnerImages) error {
	if ctx == nil || !a.Valid() || a.DomainID != p.DomainID() || a.PolicyDigest != p.Digest() || p.Host() != a.Host || p.Controller() != a.Controller ||
		(f.capsule != nil && f.spec.allocation != a) || f.imageReady == nil || p.spec.Version != GuardedDirPolicyVersion ||
		p.DomainID() != f.identity.DomainID() || images == nil || len(images.files) != 1 ||
		!f.matchesArtifacts(p) || f.spec.Verify(ctx) != nil {
		return ErrNative
	}
	client := &http.Client{Transport: guardedDirBirthTransport{f.transport(), func(ctx context.Context) bool {
		return f.spec.Verify(ctx) == nil
	}}, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}
	pool, ok := p.spec.Pools[a.GARMPoolID]
	if !ok || pool.StoragePool != a.NativePool {
		return ErrPolicy
	}
	image := images.files[pool.Fingerprint]
	if image.file == nil || pool.StoragePool != f.spec.Pool {
		return ErrPolicy
	}
	st, err := image.file.Stat()
	if err != nil || !os.SameFile(st, image.stat) || st.Size() != image.stat.Size() ||
		st.Mode() != image.stat.Mode() || st.ModTime() != image.stat.ModTime() {
		return ErrPolicy
	}
	raw, _, err := resourceExchange(ctx, client, http.MethodGet, "/1.0/images", "")
	metadata, parseErr := object(raw)
	if err != nil || parseErr != nil || !emptyResourceList(raw) ||
		!bytes.HasPrefix(bytes.TrimSpace(metadata["metadata"]), []byte("[")) ||
		f.consumeImage(nativeidentity.Fingerprint([]byte(p.Digest()+"\x00"+pool.Fingerprint))) != nil {
		return ErrNative
	}
	if err := bootstrapRunnerImage(ctx, client, image.file, st.Size(), pool.Fingerprint, pool.Arch); err != nil {
		return err
	}
	f.imageReady.Store(true)
	return nil
}

// Attach uses only the live birth and the exact reviewed allocation staged
// for it. There is no constructor that adopts another daemon after restart.
func (f FreshGuardedDirPool) Attach(ctx context.Context, a nativeidentity.DirAllocation, p Policy) (*GuardedDirClient, error) {
	if f.attached == nil || f.imageReady == nil || !f.imageReady.Load() || !a.Staged() || a.DomainID != f.identity.DomainID() || a.NativeServerKey != f.identity.ServerKey() ||
		a.NativeOrigin != f.identity.Origin() || a.NativeScope != f.identity.Scope() || a.NativePool != f.spec.Pool ||
		p.DomainID() != a.DomainID || p.Host() != a.Host || p.Controller() != a.Controller || p.Digest() != a.PolicyDigest ||
		p.spec.Version != GuardedDirPolicyVersion || p.spec.Pools[a.GARMPoolID].StoragePool != a.NativePool ||
		!f.matchesArtifacts(p) || !f.attached.CompareAndSwap(false, true) {
		return nil, ErrNative
	}
	if f.capsule != nil {
		return f.capsule.attach(ctx, a, p, f.spec)
	}
	socket, pid, err := f.domain.PrivateDaemon()
	if err != nil {
		return nil, err
	}
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, ErrNative
	}
	out := &GuardedDirClient{pidfd: fd, daemon: GuardedDirDaemon{Socket: socket, PID: pid, LXCVersion: f.spec.LXCVersion,
		PoolSource: f.spec.Source, StorageSource: f.spec.Source, Allocation: a, OwnerBoundary: f.spec.Verify}}
	open, executable, err := pinDirDaemonExecutable(ctx, pid, 0, p.spec.NativeSHA256)
	out.executable = open
	if err != nil {
		out.Close()
		return nil, ErrNative
	}
	transport := guardedDirBirthTransport{f.domain, func(ctx context.Context) bool {
		return out.peerAlive() && matchesDirDaemonExecutable(pid, 0, executable) && f.spec.Verify(ctx) == nil
	}}
	out.transport = &Client{policy: p, http: &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}}
	if out.scope(ctx) != nil {
		out.Close()
		return nil, ErrNative
	}
	return out, nil
}

func (f FreshGuardedDirPool) matchesArtifacts(p Policy) bool {
	if f.capsule != nil {
		return f.capsule.matchesArtifacts(p)
	}
	return f.domain != nil && f.domain.Birth().BinarySHA256 == p.spec.NativeSHA256 && f.domain.Birth().LauncherSHA256 == p.spec.LauncherSHA256
}

func (f FreshGuardedDirPool) transport() http.RoundTripper {
	if f.capsule != nil {
		return f.capsule.transport
	}
	return f.domain
}

func (f FreshGuardedDirPool) consumeImage(commitment string) error {
	if f.capsule != nil {
		return f.capsule.consume("image", commitment)
	}
	return f.domain.ConsumeDirImageBirth(commitment)
}

type guardedDirBirthTransport struct {
	domain  http.RoundTripper
	current func(context.Context) bool
}

func (t guardedDirBirthTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if !t.current(r.Context()) {
		return nil, ErrNative
	}
	return t.domain.RoundTrip(r)
}

// CheckDirCapsuleIdentity joins a guardian-authenticated Unix transport to
// the enrolled Incus identity. It is a read only; it does not claim a pool
// birth, grant guest execution, or adopt a native lifecycle client.
func CheckDirCapsuleIdentity(ctx context.Context, transport http.RoundTripper, a nativeidentity.DirAllocation, lxcVersion string) error {
	if ctx == nil || transport == nil || !a.Valid() || !a.Staged() ||
		a.NativeProject != "default" || !validNativeDriverVersion(lxcVersion) {
		return ErrNative
	}
	client := &http.Client{Transport: transport, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrNative }}
	raw, resp, err := resourceExchange(ctx, client, http.MethodGet, "/1.0", "")
	if err != nil || resp.StatusCode != http.StatusOK || !protectedStartupListenersEmpty(raw) {
		return ErrNative
	}
	id, err := parsePinnedIncusIdentity(raw, a.DomainID, time.Now().UTC(), GuardedDirNativeVersion, lxcVersion, a.NativeProject)
	if err != nil || id.ServerKey() != a.NativeServerKey || id.Origin() != a.NativeOrigin || id.Scope() != a.NativeScope {
		return ErrNative
	}
	return nil
}
