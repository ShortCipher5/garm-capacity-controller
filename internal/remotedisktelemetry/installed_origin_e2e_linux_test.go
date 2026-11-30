package remotedisktelemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/sys/unix"
)

// This executes the release binary, a real dropped UID, pidfd/packet custody,
// ext4 statfs and mTLS read; the upstream Incus API and original gateway are
// explicitly TEST FIXTURES, not production identities. No fixture flag exists
// in the release binary. The workflow supplies a private empty /etc tmpfs.
func TestInstalledOriginalEndToEnd(t *testing.T) {
	root := os.Getenv("GCC_INSTALLED_DISK_FIXTURE")
	if root == "" {
		t.Skip("requires isolated disposable host fixture")
	}
	if os.Geteuid() != 0 || !strings.HasPrefix(root, "/tmp/gcc-installed-disk-") || filepath.Clean(root) != root || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Fatal("not disposable qualification")
	}
	var fs unix.Statfs_t
	if unix.Statfs("/etc", &fs) != nil || fs.Type != unix.TMPFS_MAGIC {
		t.Fatal("refusing non-private /etc")
	}
	if e := os.Mkdir(localReviewRoot, 0755); e != nil {
		t.Fatal(e)
	}
	const uid = 65534
	// Fixture files are inaccessible to the privileged service via ordinary
	// owner-only loader: it must exec the properly isolated helper to read them.
	save := func(name string, b []byte, owner int) {
		t.Helper()
		path := filepath.Join(localReviewRoot, name)
		if e := os.WriteFile(path, b, 0600); e != nil {
			t.Fatal(e)
		}
		if e := os.Chown(path, owner, owner); e != nil {
			t.Fatal(e)
		}
	}
	enc := func(v any) []byte {
		x, e := json.Marshal(v)
		if e != nil {
			t.Fatal(e)
		}
		return x
	}
	hash := func(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }
	display, displayTrust, _, _ := testHTTPRoute(t, http.NotFoundHandler())
	incusIdentity, _, _, _ := testHTTPRoute(t, http.NotFoundHandler())
	daemonCert := incusIdentity.Certificate()
	v := testBirth()
	v.ServerSPKI = hash(daemonCert.RawSubjectPublicKeyInfo)
	replacement := v
	replacement.StockInstance = "33333333-3333-4333-8333-333333333333"
	if !custodyUUID(replacement.StockInstance) || replacement == v || receiptDigest(replacement) == receiptDigest(v) {
		t.Fatal("fixture must replace the GARM row with a different valid identity")
	}
	mode := os.Getenv("GCC_DISK_WITHDRAWAL")
	switch mode {
	case "row", "denied", "incarnation", "mount":
	default:
		t.Fatal("missing or unknown withdrawal case")
	}
	var changed atomic.Bool
	var replacementSent atomic.Bool
	gateway, client, _, _ := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != diskallocation.Path || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			w.WriteHeader(403)
			return
		}
		q := v
		if changed.Load() && mode == "denied" {
			replacementSent.Store(true)
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if changed.Load() && mode == "row" {
			q = replacement
			replacementSent.Store(true)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
		_ = json.NewEncoder(w).Encode(q)
	}))
	certs := func(prefix string, chain [][]byte, key any) {
		raw, e := x509.MarshalPKCS8PrivateKey(key)
		if e != nil {
			t.Fatal(e)
		}
		pemCert := func(b []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}) }
		save(prefix+"-ca.pem", pemCert(chain[1]), uid)
		save(prefix+"-cert.pem", pemCert(chain[0]), uid)
		save(prefix+"-key.pem", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: raw}), uid)
	}
	certs("original", client.TLS.Certificates[0].Certificate, client.TLS.Certificates[0].PrivateKey)
	certs("display", display.TLS.Certificates[0].Certificate, display.TLS.Certificates[0].PrivateKey)
	save("original.json", enc(originalConfig{Origin: gateway.URL, ServerPin: hash(gateway.Certificate().RawSubjectPublicKeyInfo), Host: v.Host, Reservation: v.Reservation}), uid)
	daemonRoot := filepath.Join(root, "daemon")
	pool := "pool"
	poolPath := filepath.Join(daemonRoot, "storage-pools", pool)
	socket, e := net.Listen("unix", daemonRoot+"/unix.socket")
	if e != nil {
		t.Fatal(e)
	}
	defer socket.Close()
	api := http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Query().Get("project") != v.Project {
			t.Error("unexpected API method/project")
			w.WriteHeader(403)
			return
		}
		var meta any
		switch r.URL.Path {
		case "/1.0":
			meta = map[string]any{"api_version": "1.0", "auth": "trusted", "environment": map[string]any{"server_name": v.Server, "server_clustered": false, "server_version": v.Version, "certificate_fingerprint": hash(daemonCert.Raw), "certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: daemonCert.Raw}))}}
		case "/1.0/instances/" + v.Instance:
			conf := map[string]string{"user.runner-controller-id": v.Controller, "user.runner-pool-id": v.Pool, "user.garm-capacity.reservation": v.Reservation, "volatile.uuid": v.UUID, "volatile.uuid.generation": v.Generation}
			if changed.Load() && mode == "incarnation" {
				conf["volatile.uuid"] = replacement.StockInstance
				if conf["volatile.uuid"] == v.UUID {
					t.Error("replacement incarnation must differ")
				}
				replacementSent.Store(true)
			}
			meta = map[string]any{"name": v.Instance, "type": "container", "project": v.Project, "config": conf, "expanded_config": conf, "expanded_devices": map[string]any{"root": map[string]string{"path": "/", "pool": pool, "type": "disk"}}, "status_code": 103, "created_at": v.Created}
		case "/1.0/storage-pools/" + pool:
			meta = map[string]any{"name": pool, "driver": "dir", "status": "Created", "config": map[string]string{"source": poolPath}}
		default:
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "sync", "status_code": 200, "metadata": meta})
	})}
	go api.Serve(socket)
	defer api.Close()
	var st unix.Statx_t
	if unix.Statx(unix.AT_FDCWD, poolPath, 0, unix.STATX_INO|unix.STATX_MNT_ID_UNIQUE, &st) != nil || !incusDirectoryPath(daemonRoot) {
		t.Fatal("fixture mount")
	}
	var ns unix.Stat_t
	if unix.Stat("/proc/self/ns/mnt", &ns) != nil {
		t.Fatal("fixture ns")
	}
	boot, e := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if e != nil {
		t.Fatal(e)
	}
	until := time.Now().UTC().Add(30 * time.Second)
	scope := hostinventory.DirFilesystemScope{HostFingerprint: v.ServerSPKI, StoragePool: pool, BootID: strings.TrimSpace(string(boot)), MountNamespace: ns.Ino, MountID: st.Mnt_id, DeviceMajor: st.Dev_major, DeviceMinor: st.Dev_minor}
	rv := enc(localReviewDocument{Kind: "reviewed-local-runner-disk/v1", Scope: projectScope(scope), DirectoryInode: st.Ino, ExpiresAt: until.Format(time.RFC3339Nano), ServerKey: hash(display.Certificate().RawSubjectPublicKeyInfo), ClientKey: hex.EncodeToString(displayTrust.ClientKeySHA256[:])})
	save("review.json", rv, uid)
	executable, e := os.ReadFile("/proc/self/exe")
	if e != nil {
		t.Fatal(e)
	}
	save("supervisor.json", enc(supervisorConfig{DaemonRoot: daemonRoot, Executable: hash(executable), UID: uid, GID: uid, Review: rv}), 0)
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, root+"/capacity-runner-disk-telemetry", "supervise-reviewed")
	var log bytes.Buffer
	cmd.Stderr = &log
	if e := cmd.Start(); e != nil {
		t.Fatal(e)
	}
	done := make(chan struct{})
	var supervisorErr error
	go func() {
		supervisorErr = cmd.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(time.Second):
		}
	}()
	review := Review{Scope: scope, DirectoryInode: st.Ino, ExpiresAt: until, PeerKeySHA256: sha256.Sum256(display.Certificate().RawSubjectPublicKeyInfo)}
	reader, e := NewHTTPReader("https://"+localListenAddr, review, displayTrust)
	if e != nil {
		t.Fatal(e)
	}
	var ok bool
	for range 100 {
		select {
		case <-done:
			t.Fatalf("installed supervisor exited: %v %s", supervisorErr, log.String())
		default:
		}
		if reading, e := reader.Read(ctx, review); e == nil && reading.TotalBytes > 0 && reading.AvailableBytes > 0 {
			ok = true
			break
		}
		time.Sleep(70 * time.Millisecond)
	}
	if !ok {
		t.Fatal("installed entrypoint never served the disposable scoped ext4 route")
	}
	if mode == "mount" {
		// Keep the same path, device and bytes but replace the mount identity.
		if e := unix.Mount(poolPath, poolPath, "", unix.MS_BIND, ""); e != nil {
			t.Fatal(e)
		}
		var fresh unix.Statx_t
		if unix.Statx(unix.AT_FDCWD, poolPath, 0, unix.STATX_MNT_ID_UNIQUE, &fresh) != nil || fresh.Mnt_id == st.Mnt_id {
			t.Fatal("fixture did not replace the mount")
		}
		replacementSent.Store(true)
	}
	changed.Store(true)
	assertWithdrawn := func() {
		t.Helper()
		if reading, e := reader.Read(ctx, review); e == nil || reading != (DisplayReading{}) {
			t.Fatalf("served a disk sample after %s withdrawal: %+v (error %v)", mode, reading, e)
		}
	}
	// An immediate retry can be refused by the one in-flight collector
	// guard before reaching the gateway. Demand a checked changed receipt,
	// and do not permit any of the attempts to disclose a sample.
	proofDeadline := time.Now().Add(3 * time.Second)
	for {
		assertWithdrawn()
		if replacementSent.Load() {
			break
		}
		if time.Now().After(proofDeadline) {
			t.Fatalf("withdrawal did not exercise %s", mode)
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-done:
	case <-time.After(4 * time.Second):
		t.Fatal("did not withdraw installed service")
	}
	if mode == "mount" {
		if e := unix.Unmount(poolPath, 0); e != nil {
			t.Fatal(e)
		}
	}
	changed.Store(false)
	assertWithdrawn() // restoring the original proof cannot revive this lease
}
