package managedgarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

// Session owns stock administration credentials in the root supervisor only.
// It is NOT native capacity authority. It cannot increase pool capacity.
type Session struct {
	mu        sync.Mutex
	spec      Specification
	trust     *tls.Config
	namespace string
	record    bootstrapRecord
	token     string
	revoked   bool
	// Only the dedicated dormantReader constructor populates this callback.
	// Such a session exposes no general managed API or mutation.
	dormantObserve       func(context.Context) (Observation, error)
	dormantPools         [2]string
	dormantAuthenticated bool
}

// Bootstrap uses only actual observed topology and the prepared private root
// credential. Its durable attempt marker makes first-run at-most-once, including
// process restarts and lost responses. No containers are started here.
func Bootstrap(ctx context.Context, spec Specification) error {
	if os.Geteuid() != 0 {
		return ErrBoundary
	}
	files, e := openBootstrapFiles(spec.AdminSecretDirectory, 0)
	if e != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	observed, e := Observe(ctx, spec)
	if e != nil {
		return ErrBoundary
	}
	trust, e := readStockTrust(spec)
	if e != nil {
		return ErrBoundary
	}
	s := &Session{spec: spec, namespace: observed.Namespace(), trust: trust}
	_, _, e = bootstrapProtocol(ctx, files, spec.GarmID, s.exchange)
	return e
}

// OpenSession never invokes first-run or adopts a missing bootstrap record.
// Authentication is renewed using the same generated private credential and the
// authenticated controller ID must still match the immutable bootstrap record.
func OpenSession(ctx context.Context, spec Specification) (*Session, error) {
	return openSession(ctx, spec, nil, [2]string{})
}

func openSession(ctx context.Context, spec Specification, dormant func(context.Context) (Observation, error), pools [2]string) (*Session, error) {
	if os.Geteuid() != 0 {
		return nil, ErrBoundary
	}
	files, e := openBootstrapFiles(spec.AdminSecretDirectory, 0)
	if e != nil {
		return nil, ErrBoundary
	}
	defer files.root.Close()
	var before bootstrapRecord
	if files.read("bootstrap-record.json", &before) != nil || !stockUUID(before.ControllerID) {
		return nil, ErrBoundary
	}
	var attempt bootstrapAttempt
	if files.read("bootstrap-attempt.json", &attempt) != nil || before.bootstrapAttempt != attempt {
		return nil, ErrBoundary
	}
	var observed Observation
	if dormant == nil {
		observed, e = Observe(ctx, spec)
	} else {
		observed, e = dormant(ctx)
	}
	if e != nil {
		return nil, ErrBoundary
	}
	trust, e := readStockTrust(spec)
	if e != nil {
		return nil, ErrBoundary
	}
	s := &Session{spec: spec, namespace: observed.Namespace(), trust: trust, dormantObserve: dormant, dormantPools: pools}
	record, token, e := authenticateExistingProtocol(ctx, files, spec.GarmID, before, s.exchange)
	if e != nil || record != before {
		return nil, ErrBoundary
	}
	s.record = record
	s.token = token
	s.dormantAuthenticated = dormant != nil
	return s, nil
}
func (s *Session) Close() { s.mu.Lock(); defer s.mu.Unlock(); s.revoked = true; s.token = "" }
func (s *Session) ControllerID() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked {
		return ""
	}
	return s.record.ControllerID
}
func (s *Session) check(ctx context.Context) (Observation, error) {
	if s.revoked {
		return Observation{}, ErrBoundary
	}
	var o Observation
	var e error
	if s.dormantObserve != nil {
		o, e = s.dormantObserve(ctx)
	} else {
		o, e = Observe(ctx, s.spec)
	}
	if e != nil || o.Namespace() != s.namespace {
		s.revoked = true
		s.token = ""
		return Observation{}, ErrBoundary
	}
	return o, nil
}

// Namespace switching is confined to a dedicated locked OS thread. If restore
// fails, the goroutine exits without unlocking so Go destroys that thread rather
// than returning it to the scheduler in the wrong network namespace.
func dialNamespace(ctx context.Context, namespace *os.File) (net.Conn, error) {
	return dialNamespaceAddress(ctx, namespace, "127.0.0.1:9998")
}

const stockIngressNamespaceTarget = "127.0.0.1:8443"

// Keep the preexisting stock/gateway dial authority unchanged. Only the
// explicitly separate ingress transport may use the fixed ingress endpoint.
func namespaceDialAllowed(address string, ingressOnly bool) bool {
	if ingressOnly {
		return address == stockIngressNamespaceTarget
	}
	return address == "127.0.0.1:9998" || address == "127.0.0.1:9443" || address == "127.0.0.1:9445"
}

func dialNamespaceAddress(ctx context.Context, namespace *os.File, address string) (net.Conn, error) {
	return dialScopedNamespaceAddress(ctx, namespace, address, false, dialNamespaceOnThread)
}
func dialStockIngressNamespace(ctx context.Context, namespace *os.File) (net.Conn, error) {
	return dialScopedNamespaceAddress(ctx, namespace, stockIngressNamespaceTarget, true, dialNamespaceOnThread)
}

// Shared dispatch gate; the old route and ingress route never acquire one
// another's authority. The actual transport remains the locked-thread dial.
func dialScopedNamespaceAddress(ctx context.Context, namespace *os.File, address string, ingressOnly bool, dispatch func(context.Context, *os.File, string) (net.Conn, error)) (net.Conn, error) {
	if ctx == nil || namespace == nil || dispatch == nil || !namespaceDialAllowed(address, ingressOnly) {
		return nil, ErrBoundary
	}
	return dispatch(ctx, namespace, address)
}

func dialNamespaceOnThread(ctx context.Context, namespace *os.File, address string) (net.Conn, error) {
	type result struct {
		connection net.Conn
		err        error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		original, e := os.Open("/proc/thread-self/ns/net")
		if e != nil {
			runtime.UnlockOSThread()
			done <- result{err: ErrBoundary}
			return
		}
		defer original.Close()
		if unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET) != nil {
			runtime.UnlockOSThread()
			done <- result{err: ErrBoundary}
			return
		}
		connection, e := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, "tcp4", address)
		if unix.Setns(int(original.Fd()), unix.CLONE_NEWNET) != nil {
			if connection != nil {
				connection.Close()
			}
			done <- result{err: ErrBoundary}
			return
		}
		runtime.UnlockOSThread()
		done <- result{connection, e}
	}()
	// Dial has the supplied deadline. Waiting for restoration avoids closing the
	// pinned namespace descriptor while the locked thread is still entering it.
	r := <-done
	return r.connection, r.err
}
func (s *Session) exchange(ctx context.Context, method, path, token string, body any) ([]byte, error) {
	return s.exchangeCollection(ctx, method, path, token, body, false)
}

func (s *Session) exchangeCollection(ctx context.Context, method, path, token string, body any, complete bool) ([]byte, error) {
	if s.dormantObserve != nil && !dormantExchangeAllowed(s.dormantAuthenticated, s.dormantPools, method, path, token != "", body != nil, complete) {
		return nil, ErrBoundary
	}
	o, e := s.check(ctx)
	if e != nil {
		return nil, ErrBoundary
	}
	namespace, e := o.OpenNetworkNamespace()
	if e != nil {
		s.revoked = true
		return nil, ErrBoundary
	}
	defer namespace.Close()
	tr := &http.Transport{Proxy: nil, TLSClientConfig: s.trust, DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return dialNamespace(ctx, namespace) }, ResponseHeaderTimeout: 10 * time.Second}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrBoundary }}
	var raw []byte
	if body != nil {
		raw, e = json.Marshal(body)
		if e != nil {
			return nil, ErrBoundary
		}
	}
	req, e := http.NewRequestWithContext(ctx, method, "https://127.0.0.1:9998"+path, bytes.NewReader(raw))
	if e != nil {
		return nil, ErrBoundary
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	response, e := client.Do(req)
	if e != nil {
		return nil, ErrBoundary
	}
	defer response.Body.Close()
	if complete && !dormantCollectionHeaders(response.Header) {
		return nil, ErrBoundary
	}
	raw, e = io.ReadAll(io.LimitReader(response.Body, (4<<20)+1))
	if e != nil || len(raw) > 4<<20 {
		return nil, ErrBoundary
	}
	if _, e = s.check(ctx); e != nil {
		return nil, ErrBoundary
	}
	if e := s.checkResponseStatus(method, path, response.StatusCode); e != nil {
		return nil, e
	}
	return raw, nil
}

// RoundTrip is used only by the scoped management adapter in the root process.
// No arbitrary upstream endpoint, login/token read or pass-through route exists.
// Full capacity increases require a future genuine native authority contract;
// this implementation permits pauses and fresh-read strict maximum reductions.
// Reductions do not release charges or change the minimum-idle target.
func (s *Session) RoundTrip(r *http.Request) (*http.Response, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.dormantObserve != nil || r == nil || r.URL == nil || r.URL.Scheme != "https" || r.URL.Host != "managed-garm.invalid" || r.URL.RawQuery != "" || r.URL.RawPath != "" || r.URL.Fragment != "" || r.URL.User != nil || s.token == "" || s.revoked {
		return nil, ErrBoundary
	}
	path := r.URL.Path
	prefix := "/api/v1/pools/"
	repoPrefix := "/api/v1/repositories/"
	allowedPool := len(path) > len(prefix) && path[:len(prefix)] == prefix && stockUUID(path[len(prefix):])
	allowedRepo := len(path) > len(repoPrefix) && path[:len(repoPrefix)] == repoPrefix && stockUUID(path[len(repoPrefix):])
	if !allowedPool && !allowedRepo {
		return nil, ErrBoundary
	}
	var raw []byte
	var err error
	if r.Method == http.MethodPut && allowedPool {
		if r.Body == nil {
			return nil, ErrBoundary
		}
		payload, e := io.ReadAll(io.LimitReader(r.Body, 4097))
		if e != nil || len(payload) > 4096 {
			return nil, ErrBoundary
		}
		update, e := decodeStockPoolUpdate(payload)
		if e != nil {
			return nil, ErrBoundary
		}
		if update.Maximum != nil && *update.Maximum > 0 {
			// Stock still has no CAS: serialize the exact final review GET
			// and reduction PUT under this topology-checked Session.
			raw, err = s.exchangeMaximumReduction(r.Context(), path[len(prefix):], update, s.exchange)
		} else {
			raw, err = s.exchange(r.Context(), r.Method, path, s.token, update)
		}
	} else if r.Method == http.MethodGet {
		raw, err = s.exchange(r.Context(), r.Method, path, s.token, nil)
	} else {
		return nil, ErrBoundary
	}
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: 200, Status: "200 OK", Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(bytes.NewReader(raw)), ContentLength: int64(len(raw)), Request: r}, nil
}

// Identity binds the existing settings journal to the authenticated stock
// controller and container, not a reusable URL or caller-selected source hash.
func (s *Session) Identity() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" || !stockUUID(s.record.ControllerID) {
		return ""
	}
	sum := sha256.Sum256([]byte("managed-stock-settings/v1\x00" + s.spec.GarmID + "\x00" + s.record.ControllerID))
	return hex.EncodeToString(sum[:])
}
func (s *Session) Verify(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, e := s.check(ctx)
	return e
}

// Listen binds only the dedicated loopback proxy port in the currently observed
// namespace. The caller must wrap this listener with pinned mutual TLS.
func (s *Session) Listen(ctx context.Context) (net.Listener, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	o, e := s.check(ctx)
	if e != nil {
		return nil, e
	}
	namespace, e := o.OpenNetworkNamespace()
	if e != nil {
		return nil, ErrBoundary
	}
	defer namespace.Close()
	type result struct {
		listener net.Listener
		err      error
	}
	done := make(chan result, 1)
	go func() {
		runtime.LockOSThread()
		original, e := os.Open("/proc/thread-self/ns/net")
		if e != nil {
			runtime.UnlockOSThread()
			done <- result{err: ErrBoundary}
			return
		}
		defer original.Close()
		if unix.Setns(int(namespace.Fd()), unix.CLONE_NEWNET) != nil {
			runtime.UnlockOSThread()
			done <- result{err: ErrBoundary}
			return
		}
		listener, e := (&net.ListenConfig{}).Listen(ctx, "tcp4", "127.0.0.1:9445")
		if unix.Setns(int(original.Fd()), unix.CLONE_NEWNET) != nil {
			if listener != nil {
				listener.Close()
			}
			done <- result{err: ErrBoundary}
			return
		}
		runtime.UnlockOSThread()
		done <- result{listener, e}
	}()
	r := <-done
	if r.err != nil {
		return nil, ErrBoundary
	}
	if _, e = s.check(ctx); e != nil {
		r.listener.Close()
		return nil, e
	}
	return r.listener, nil
}

// ReadCollection is root-internal input to the scoped read facade. Its caller
// must project/restrict rows before returning anything to a controller. There is
// no arbitrary path, query, token/header forwarding or write capability here.
func (s *Session) ReadCollection(ctx context.Context, path string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" {
		return nil, ErrBoundary
	}
	switch path {
	case "/api/v1/jobs":
		return ReadStockJobs(func(page string) ([]byte, error) { return s.exchange(ctx, http.MethodGet, page, s.token, nil) })
	case "/api/v1/instances", "/api/v1/pools":
	default:
		if !strings.HasPrefix(path, "/api/v1/pools/") || !stockUUID(strings.TrimPrefix(path, "/api/v1/pools/")) {
			return nil, ErrBoundary
		}
	}
	return s.exchange(ctx, http.MethodGet, path, s.token, nil)
}

func (s *Session) ReadInstances(ctx context.Context) ([]byte, error) {
	return s.ReadCollection(ctx, "/api/v1/instances")
}

// ReadGuardianInstances refuses paginated/truncated stock collections before
// the host-visible scope is projected. It grants no raw HTTP route.
func (s *Session) ReadGuardianInstances(ctx context.Context) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" {
		return nil, ErrBoundary
	}
	return s.exchangeCollection(ctx, http.MethodGet, "/api/v1/instances", s.token, nil, true)
}

// ValidateSupervisorFilePath rejects rename/symlink authority through writable
// ancestors. Callers must still use securefiles for owner/mode/no-follow checks
// on the leaf; this helper confers no runtime authority.
func ValidateSupervisorFilePath(path string) error {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/" {
		return ErrBoundary
	}
	return rootControlledAncestors(filepath.Dir(path))
}

// StockGARM022AMD64SHA256 is the reviewed single garm ELF from the official
// 0.2.2 linux-amd64 release archive (archive SHA-256: 43daaa4f76af2749beaf962778b031ee5b68f773fdea8c4108548eac1ecd3538).
const StockGARM022AMD64SHA256 = "88999c32ae07b2be450cdd467c8925721951da1c1d51813f932c663c6e4a37d9"

// Debian merged-/usr exposes /bin as the literal link usr/bin. Inspect the
// link without traversing it; providerExecutable still requires every component
// of exactly one selected physical path to be link-free. Never try a fallback.
func verifyDormantExecutable(root *os.Root, digest string, running os.FileInfo) error {
	bin, err := root.Lstat("bin")
	if err != nil || running == nil {
		return ErrBoundary
	}
	path := "bin/garm"
	if bin.Mode()&os.ModeSymlink != 0 {
		target, err := root.Readlink("bin")
		if err != nil || target != "usr/bin" {
			return ErrBoundary
		}
		path = "usr/bin/garm"
	} else if !bin.IsDir() {
		return ErrBoundary
	}
	image, err := providerExecutable(root, path, digest)
	if err != nil || !os.SameFile(image, running) {
		return ErrBoundary
	}
	after, err := root.Lstat("bin")
	if err != nil || !os.SameFile(bin, after) {
		return ErrBoundary
	}
	return nil
}

// ReadDormantStock022 performs a bounded, private two-pool read under the pinned
// stock executable and managed authority, without disclosing credentials.
func (s *Session) ReadDormantStock022(ctx context.Context, executable string, pools []string) ([]byte, [][]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" || executable != StockGARM022AMD64SHA256 || len(pools) != 2 ||
		!stockUUID(pools[0]) || !stockUUID(pools[1]) || pools[0] >= pools[1] || s.dormantObserve != nil && ([2]string{pools[0], pools[1]} != s.dormantPools) {
		return nil, nil, ErrBoundary
	}
	checkExe := func() (Observation, error) {
		o, err := s.check(ctx)
		if err != nil {
			return Observation{}, ErrBoundary
		}
		root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", o.garmPID))
		if err != nil {
			return Observation{}, ErrBoundary
		}
		defer root.Close()
		actual, exeErr := os.Stat(fmt.Sprintf("/proc/%d/exe", o.garmPID))
		if exeErr != nil || verifyDormantExecutable(root, executable, actual) != nil {
			return Observation{}, ErrBoundary
		}
		return o, nil
	}
	before, err := checkExe()
	if err != nil {
		return nil, nil, err
	}
	instances, err := s.exchangeCollection(ctx, http.MethodGet, "/api/v1/instances", s.token, nil, true)
	if err != nil {
		return nil, nil, err
	}
	facts := make([][]byte, 2)
	for i, p := range pools {
		facts[i], err = s.exchangeCollection(ctx, http.MethodGet, "/api/v1/pools/"+p, s.token, nil, true)
		if err != nil {
			return nil, nil, err
		}
	}
	after, err := checkExe()
	if err != nil || after.garmPID != before.garmPID || after.processStart != before.processStart || after.namespace != before.namespace {
		return nil, nil, ErrBoundary
	}
	return instances, facts, nil
}

func dormantCollectionHeaders(h http.Header) bool {
	for k := range h {
		k = strings.ToLower(k)
		if k == "link" || k == "content-range" || strings.Contains(k, "page") || strings.Contains(k, "continuation") ||
			strings.Contains(k, "cursor") || strings.Contains(k, "total-count") || strings.Contains(k, "has-more") {
			return false
		}
	}
	return true
}
