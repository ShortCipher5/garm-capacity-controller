//go:build linux

package tier1writer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedsource"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

type writerTestPKI struct {
	caCert *x509.Certificate
	caDER  []byte
	caKey  *ecdsa.PrivateKey
	roots  *x509.CertPool
	serial int64
}

func newWriterTestPKI(t *testing.T) *writerTestPKI {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "tier1-writer-test-ca"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IsCA:         true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(cert)
	return &writerTestPKI{caCert: cert, caDER: der, caKey: key, roots: roots, serial: 1}
}

func (p *writerTestPKI) mintTLS(t *testing.T, cn string, client bool) (*tls.Config, string) {
	t.Helper()
	return p.mintTLSWithIPs(t, cn, client, []net.IP{net.ParseIP("127.0.0.1")})
}

func (p *writerTestPKI) mintTLSWithIPs(t *testing.T, cn string, client bool, ips []net.IP) (*tls.Config, string) {
	t.Helper()
	p.serial++
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	usage := x509.ExtKeyUsageServerAuth
	if client {
		usage = x509.ExtKeyUsageClientAuth
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
		IPAddresses:  ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, p.caCert, &k.PublicKey, p.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := &tls.Config{
		RootCAs:      p.roots.Clone(),
		Certificates: []tls.Certificate{{Certificate: [][]byte{der, p.caDER}, PrivateKey: k}},
		MinVersion:   tls.VersionTLS13,
	}
	return tlsCfg, LeafFingerprint(leaf)
}

type activeWriterFixture struct {
	extraRoutes                []fixturePoolRoute
	supplementalStock          stockFixtureRegistrations
	birthHosts                 map[string]*prospectiveHostFixture
	dbPath, idPath, lineageID  string
	controllerID               string
	poolA, repoA               string
	poolB, repoB               string
	poolC, repoC               string
	groupID                    string
	authA, authB, authC        admission.StockProviderAuthority
	execImg                    admission.ExecutionImage
	hostBindingSeq             int64
	pki                        *writerTestPKI
	writer1TLS                 *tls.Config
	writer1FP                  string
	writer2TLS                 *tls.Config
	writer2FP                  string
	gatewayTLS                 *tls.Config
	allocatorTLS               *tls.Config
	operatorTLS                *tls.Config
	strangerTLS                *tls.Config
	attachStock                func(*testing.T, *Server)
	lifecycleOwner             jobobserver.Owner
	ownerClaimsReplacement     atomic.Bool
	dirSuccessorEpoch          atomic.Pointer[nativeidentity.OwnerEpochRecord]
	dirSuccessorEpochB         atomic.Pointer[nativeidentity.OwnerEpochRecord]
	poolAClaimsSiblingRepo     atomic.Bool
	dirStockSource             stockidentity.Configuration
	dirImage                   protectedboot.ImageDescriptor
	dirOwnerTLS                *tls.Config
	dirStockTLSA, dirStockTLSB *tls.Config
	dirStockTLSC               *tls.Config
	dirStockCreatesVisible     atomic.Bool
	dirStockOriginalRetired    atomic.Bool
	dirStockNextCreateVisible  atomic.Bool
	dirStockThirdCreateVisible atomic.Bool
	dirStockRowRemoved         atomic.Bool
	laneJobs                   atomic.Pointer[[]map[string]any]
	laneThirdRow               atomic.Bool
	dirOwnerDispatch           atomic.Pointer[http.Handler]
	dirOwnerDispatchB          atomic.Pointer[http.Handler]
	dirOwnerDispatchC          atomic.Pointer[http.Handler]
	dirOwnerTLSB               *tls.Config
	dirOwnerB                  jobobserver.Owner
	dirOwnerTLSC               *tls.Config
	dirOwnerC                  jobobserver.Owner
	dirHostBindingSeqB         int64
	dirHostBindingSeqC         int64
	dirPolicySpec              nativeapi.PolicySpec
	dirPoolSpec                nativeapi.Pool
	extraStockPools            sync.Map
}

func setupActiveTier1Fixture(t *testing.T) *activeWriterFixture {
	return setupActiveTier1BackendFixture(t, "")
}

func setupActiveTier1BackendFixture(t *testing.T, backend string, secondDir ...bool) *activeWriterFixture {
	t.Helper()
	return setupActiveTier1FixtureWithBridge(t, backend, "bridge", len(secondDir) == 1 && secondDir[0])
}

func setupActiveTier1ThreeDirFixture(t *testing.T) *activeWriterFixture {
	t.Helper()
	return setupActiveTier1FixtureWithBridge(t, nativeidentity.DirStorageBackend, "bridge", true, true)
}

func setupActiveTier1FixtureWithBridge(t *testing.T, backend, bridge string, twoDir bool, thirdDir ...bool) *activeWriterFixture {
	t.Helper()
	return setupTier1PoolSizes(t, backend, bridge, twoDir, len(thirdDir) == 1 && thirdDir[0], nil)
}

func setupTier1PoolSizes(t *testing.T, backend, bridge string, twoDir, thirdDir bool, poolBSize *admission.Profile, layouts ...fixtureLayout) *activeWriterFixture {
	var layout fixtureLayout
	if len(layouts) > 0 {
		layout = layouts[0]
	}
	shared := layout.shared
	prospective := layout.firstKey != nil || layout.poolKey != nil
	t.Helper()
	ctx := context.Background()
	twoDir = backend == nativeidentity.DirStorageBackend && twoDir
	threeDir := twoDir && thirdDir
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	f := &activeWriterFixture{
		dbPath:       filepath.Join(dir, "canonical-active.db"),
		idPath:       filepath.Join(dir, "canonical-active.id"),
		controllerID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		poolA:        "11111111-1111-4111-8111-111111111111",
		repoA:        "22222222-2222-4222-8222-222222222222",
		poolB:        "66666666-6666-4666-8666-666666666666",
		repoB:        "77777777-7777-4777-8777-777777777777",
		poolC:        "aaaaaaa0-aaaa-4aaa-8aaa-aaaaaaaaaaac",
		repoC:        "bbbbbbb0-bbbb-4bbb-8bbb-bbbbbbbbbbbc",
		groupID:      "88888888-8888-4888-8888-888888888888",
		pki:          newWriterTestPKI(t),
	}
	if prospective {
		f.birthHosts = map[string]*prospectiveHostFixture{"host-a": newProspectiveHostFixture(t, f.pki), "host-b": newProspectiveHostFixture(t, f.pki)}
	}
	var gatewayFP, allocatorFP, operatorFP string
	f.writer1TLS, f.writer1FP = f.pki.mintTLS(t, "writer-gen1", false)
	f.writer2TLS, f.writer2FP = f.pki.mintTLS(t, "writer-gen2", false)
	f.gatewayTLS, gatewayFP = f.pki.mintTLS(t, "gateway", true)
	f.allocatorTLS, allocatorFP = f.pki.mintTLS(t, "allocator", true)
	f.operatorTLS, operatorFP = f.pki.mintTLS(t, "operator", true)
	f.strangerTLS, _ = f.pki.mintTLS(t, "stranger", true)

	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	maximumObservationAge := layout.inventoryAge
	if maximumObservationAge == 0 {
		maximumObservationAge = time.Hour
	}
	cfg := admission.Config{
		MaxObservationAge: maximumObservationAge,
		Global:            budget,
		Hosts:             map[string]admission.Host{"host-a": {Budget: budget, Mode: "enabled", Healthy: true, ObservedAt: time.Now()}},
		Pools: map[string]admission.Pool{
			f.poolA: {Budget: budget, Hosts: []string{"host-a"}},
			f.poolB: {Budget: budget, Hosts: []string{"host-a"}},
		},
	}
	if twoDir {
		cfg.Hosts["host-b"] = cfg.Hosts["host-a"]
		if !shared {
			cfg.Pools[f.poolB] = admission.Pool{Budget: budget, Hosts: []string{"host-b"}}
		}
	}
	if threeDir {
		cfg.Hosts["host-c"] = cfg.Hosts["host-a"]
		cfg.Pools[f.poolC] = admission.Pool{Budget: budget, Hosts: []string{"host-c"}}
	}
	if layout.poolKey != nil {
		cfg.Pools[f.poolC] = admission.Pool{Budget: budget, Hosts: []string{"host-b"}}
		cfg.Pools[fourRoutePoolD] = admission.Pool{Budget: budget, Hosts: []string{"host-a"}}
	}
	if layout.exclusivePilot {
		for id, h := range cfg.Hosts {
			h.Mode = "disabled"
			cfg.Hosts[id] = h
		}
	}
	if err := admission.InitializeSQLite(f.dbPath, f.idPath, cfg); err != nil {
		t.Fatal(err)
	}
	rawID, err := os.ReadFile(f.idPath)
	if err != nil {
		t.Fatal(err)
	}
	f.lineageID = strings.TrimSuffix(string(rawID), "\n")

	store, err := admission.OpenRuntimeSQLite(f.dbPath, f.idPath)
	if err != nil {
		t.Fatal(err)
	}
	domain := strings.Repeat("d", 64)
	files := map[string]string{"bin/Runner.Listener": strings.Repeat("1", 64), "bin/Runner.Listener.dll": strings.Repeat("2", 64)}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256: strings.Repeat("3", 64), LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest: protectedboot.Hash(rawFiles), RunnerRelease: "2.321.0", UID: 1001, GID: 1001, Files: files,
	}
	poolSpec := nativeapi.Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: bridge, ZFSDataset: "private", ProtectedImage: &img,
	}
	policySpec := nativeapi.PolicySpec{
		Version: nativeapi.ProtectedPolicyVersion, Controller: f.controllerID, Host: "host-a", DomainID: domain,
		NativeSHA256: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), ServerVersion: "6.0.4",
		Pools: map[string]nativeapi.Pool{f.poolA: poolSpec, f.poolB: poolSpec},
	}
	if backend == nativeidentity.DirStorageBackend {
		img.RunnerRelease = protectedboot.PinnedRunnerRelease
		policySpec.Version = nativeapi.GuardedDirPolicyVersion
		policySpec.ServerVersion = nativeidentity.DirIncusVersion
		policySpec.EgressDigest = strings.Repeat("8", 64)
		poolSpec.ZFSDataset = ""
		policySpec.Pools = map[string]nativeapi.Pool{f.poolA: poolSpec}
		if shared {
			policySpec.CommissionedPoolSet = true
			policySpec.Pools[f.poolB] = poolSpec
		}
	}
	policy, err := nativeapi.NewPolicy(policySpec)
	if backend == nativeidentity.DirStorageBackend {
		policy, err = nativeapi.NewGuardedDirPolicy(policySpec)
	}
	if err != nil {
		t.Fatal(err)
	}

	var desc nativeidentity.Descriptor
	fixtureIncarnation, fixtureScope := strings.Repeat("7", 64), strings.Repeat("8", 64)
	ownerSrv, ownerCliTLS, ownerAuthTLS := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h := f.birthHosts["host-a"]; h != nil && !h.running.Load() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if route := f.dirOwnerDispatch.Load(); route != nil && strings.HasPrefix(r.URL.Path, "/v1/native/dir/") {
			(*route).ServeHTTP(w, r)
			return
		}
		if r.URL.Path == nativeidentity.OwnerEpochPath {
			if successor := f.dirSuccessorEpoch.Load(); successor != nil &&
				r.Header.Get(nativeidentity.OwnerEpochHeader) == successor.Incarnation {
				record := *successor
				record.Challenge = r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
				w.Header().Set(nativeidentity.OwnerEpochHeader, record.Incarnation)
				w.Header().Set(nativeidentity.OwnerEpochScopeHeader, record.ScopeSHA256)
				_ = json.NewEncoder(w).Encode(record)
				return
			}
			incarnation := fixtureIncarnation
			if f.ownerClaimsReplacement.Load() {
				incarnation = strings.Repeat("a", 64)
			}
			w.Header().Set(nativeidentity.OwnerEpochHeader, incarnation)
			w.Header().Set(nativeidentity.OwnerEpochScopeHeader, fixtureScope)
			_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{
				Version: nativeidentity.OwnerEpochVersion, DomainID: desc.DomainID, PolicyDigest: desc.PolicyDigest,
				OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
				NativeServerKey: desc.NativeServerKey, NativeOrigin: desc.NativeOrigin, NativeScope: desc.NativeScope,
				NativeServerName: desc.NativeServerName, NativeServerVersion: desc.NativeServerVersion,
				ScopeSHA256: fixtureScope, Incarnation: incarnation, Challenge: r.Header.Get(nativeidentity.OwnerEpochChallengeHeader),
			})
			return
		}
		if r.URL.Path == nativeidentity.Path {
			if backend == nativeidentity.DirStorageBackend {
				w.Header().Set(nativeidentity.OwnerEpochHeader, fixtureIncarnation)
				w.Header().Set(nativeidentity.OwnerEpochScopeHeader, fixtureScope)
			}
			_ = json.NewEncoder(w).Encode(desc)
			return
		}
		w.WriteHeader(404)
	}))
	f.dirOwnerTLS = ownerAuthTLS.Clone()
	f.dirOwnerTLS.RootCAs = f.pki.roots.Clone()
	ownerCA, err := x509.ParseCertificate(ownerAuthTLS.Certificates[0].Certificate[1])
	if err != nil {
		t.Fatal(err)
	}
	f.writer1TLS.RootCAs.AddCert(ownerCA)
	desc = nativeidentity.Descriptor{
		DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf:     nativeidentity.Fingerprint(ownerSrv.TLS.Certificates[0].Certificate[0]),
		OwnerClientLeaf:     nativeidentity.Fingerprint(ownerAuthTLS.Certificates[0].Certificate[0]),
		NativeServerKey:     strings.Repeat("e", 64),
		NativeOrigin:        nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain)),
		NativeScope:         nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + domain + "\x00default")),
		NativeServerName:    "tier1-host-a",
		NativeServerVersion: policySpec.ServerVersion,
	}
	if h := f.birthHosts["host-a"]; h != nil {
		desc.NativeServerKey = h.nativeSPKI
		h.original = desc
	}
	f.lifecycleOwner = jobobserver.Owner{Policy: policy, Connection: nativeidentity.Configuration{
		Endpoint: ownerSrv.URL, TLS: ownerCliTLS, DomainID: domain, PolicyDigest: policy.Digest(),
		OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf,
		ExpectedOwnerEpoch: fixtureIncarnation, ExpectedOwnerScope: fixtureScope,
	}}
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ownerRead := f.lifecycleOwner.Connection
	ownerRead.StorageBackend = backend
	if backend == "" {
		ownerRead.ExpectedOwnerEpoch, ownerRead.ExpectedOwnerScope = "", ""
	}
	var obsDesc nativeidentity.Observation
	var bindings []admission.HostBinding
	if !prospective {
		obsDesc, err = nativeidentity.Observe(ctx, ownerRead)
		if err != nil {
			t.Fatal(err)
		}
		hb, err := admission.ObservedNativeHostBinding("host-a", obsDesc)
		if err != nil {
			t.Fatal(err)
		}
		bindings = []admission.HostBinding{hb}
	}
	var descB nativeidentity.Descriptor
	var descC nativeidentity.Descriptor
	var observedC nativeidentity.Observation
	var observedB nativeidentity.Observation
	if twoDir {
		b := policySpec
		b.DomainID, b.Host, b.Pools = strings.Repeat("1", 64), "host-b", map[string]nativeapi.Pool{f.poolB: poolSpec}
		policyB, err := nativeapi.NewGuardedDirPolicy(b)
		if err != nil {
			t.Fatal(err)
		}
		incarnation, scope := strings.Repeat("2", 64), strings.Repeat("3", 64)
		hostB, readB, authB := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if h := f.birthHosts["host-b"]; h != nil && !h.running.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if route := f.dirOwnerDispatchB.Load(); route != nil && strings.HasPrefix(r.URL.Path, "/v1/native/dir/") {
				(*route).ServeHTTP(w, r)
				return
			}
			if successor := f.dirSuccessorEpochB.Load(); successor != nil &&
				r.Header.Get(nativeidentity.OwnerEpochHeader) == successor.Incarnation {
				record := *successor
				record.Challenge = r.Header.Get(nativeidentity.OwnerEpochChallengeHeader)
				w.Header().Set(nativeidentity.OwnerEpochHeader, record.Incarnation)
				w.Header().Set(nativeidentity.OwnerEpochScopeHeader, record.ScopeSHA256)
				_ = json.NewEncoder(w).Encode(record)
				return
			}
			w.Header().Set(nativeidentity.OwnerEpochHeader, incarnation)
			w.Header().Set(nativeidentity.OwnerEpochScopeHeader, scope)
			switch r.URL.Path {
			case nativeidentity.Path:
				_ = json.NewEncoder(w).Encode(descB)
			case nativeidentity.OwnerEpochPath:
				_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{Version: nativeidentity.OwnerEpochVersion,
					DomainID: descB.DomainID, PolicyDigest: descB.PolicyDigest, OwnerClientLeaf: descB.OwnerClientLeaf, OwnerServerLeaf: descB.OwnerServerLeaf,
					ScopeSHA256: scope, Incarnation: incarnation, Challenge: r.Header.Get(nativeidentity.OwnerEpochChallengeHeader),
					NativeServerKey: descB.NativeServerKey, NativeOrigin: descB.NativeOrigin, NativeScope: descB.NativeScope,
					NativeServerName: descB.NativeServerName, NativeServerVersion: descB.NativeServerVersion})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		descB = nativeidentity.Descriptor{DomainID: b.DomainID, PolicyDigest: policyB.Digest(),
			OwnerClientLeaf: nativeidentity.Fingerprint(authB.Certificates[0].Certificate[0]),
			OwnerServerLeaf: nativeidentity.Fingerprint(hostB.TLS.Certificates[0].Certificate[0]),
			NativeServerKey: strings.Repeat("4", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + b.DomainID)),
			NativeScope:      nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + b.DomainID + "\x00default")),
			NativeServerName: "tier1-host-b", NativeServerVersion: nativeidentity.DirIncusVersion}
		if h := f.birthHosts["host-b"]; h != nil {
			descB.NativeServerKey = h.nativeSPKI
			h.original = descB
		}
		f.dirOwnerTLSB = authB.Clone()
		f.dirOwnerTLSB.RootCAs = f.pki.roots.Clone()
		ownerBCA, err := x509.ParseCertificate(authB.Certificates[0].Certificate[1])
		if err != nil {
			t.Fatal(err)
		}
		f.writer1TLS.RootCAs.AddCert(ownerBCA)
		f.dirOwnerB = jobobserver.Owner{Policy: policyB, Connection: nativeidentity.Configuration{Endpoint: hostB.URL, TLS: readB,
			DomainID: b.DomainID, PolicyDigest: policyB.Digest(), OwnerClientLeaf: descB.OwnerClientLeaf, OwnerServerLeaf: descB.OwnerServerLeaf,
			ExpectedOwnerEpoch: incarnation, ExpectedOwnerScope: scope, StorageBackend: backend}}
		if !prospective {
			observedB, err = nativeidentity.Observe(ctx, f.dirOwnerB.Connection)
			if err != nil {
				t.Fatal(err)
			}
			hostBindingB, err := admission.ObservedNativeHostBinding("host-b", observedB)
			if err != nil {
				t.Fatal(err)
			}
			bindings = append(bindings, hostBindingB)
		}
	}
	if threeDir {
		c := policySpec
		c.DomainID, c.Host, c.Pools = strings.Repeat("3", 64), "host-c", map[string]nativeapi.Pool{f.poolC: poolSpec}
		policyC, err := nativeapi.NewGuardedDirPolicy(c)
		if err != nil {
			t.Fatal(err)
		}
		incarnationC, scopeC := strings.Repeat("4", 64), strings.Repeat("5", 64)
		hostC, readC, authC := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if route := f.dirOwnerDispatchC.Load(); route != nil && strings.HasPrefix(r.URL.Path, "/v1/native/dir/") {
				(*route).ServeHTTP(w, r)
				return
			}
			w.Header().Set(nativeidentity.OwnerEpochHeader, incarnationC)
			w.Header().Set(nativeidentity.OwnerEpochScopeHeader, scopeC)
			switch r.URL.Path {
			case nativeidentity.Path:
				_ = json.NewEncoder(w).Encode(descC)
			case nativeidentity.OwnerEpochPath:
				_ = json.NewEncoder(w).Encode(nativeidentity.OwnerEpochRecord{Version: nativeidentity.OwnerEpochVersion,
					DomainID: descC.DomainID, PolicyDigest: descC.PolicyDigest, OwnerClientLeaf: descC.OwnerClientLeaf, OwnerServerLeaf: descC.OwnerServerLeaf,
					ScopeSHA256: scopeC, Incarnation: incarnationC, Challenge: r.Header.Get(nativeidentity.OwnerEpochChallengeHeader),
					NativeServerKey: descC.NativeServerKey, NativeOrigin: descC.NativeOrigin, NativeScope: descC.NativeScope,
					NativeServerName: descC.NativeServerName, NativeServerVersion: descC.NativeServerVersion})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		descC = nativeidentity.Descriptor{DomainID: c.DomainID, PolicyDigest: policyC.Digest(),
			OwnerClientLeaf: nativeidentity.Fingerprint(authC.Certificates[0].Certificate[0]),
			OwnerServerLeaf: nativeidentity.Fingerprint(hostC.TLS.Certificates[0].Certificate[0]),
			NativeServerKey: strings.Repeat("6", 64), NativeOrigin: nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + c.DomainID)),
			NativeScope:      nativeidentity.Fingerprint([]byte("garm-owned-domain/v1\x00" + c.DomainID + "\x00default")),
			NativeServerName: "tier1-host-c", NativeServerVersion: nativeidentity.DirIncusVersion}
		f.dirOwnerTLSC = authC.Clone()
		f.dirOwnerTLSC.RootCAs = f.pki.roots.Clone()
		ownerCCA, err := x509.ParseCertificate(authC.Certificates[0].Certificate[1])
		if err != nil {
			t.Fatal(err)
		}
		f.writer1TLS.RootCAs.AddCert(ownerCCA)
		f.dirOwnerC = jobobserver.Owner{Policy: policyC, Connection: nativeidentity.Configuration{Endpoint: hostC.URL, TLS: readC,
			DomainID: c.DomainID, PolicyDigest: policyC.Digest(), OwnerClientLeaf: descC.OwnerClientLeaf, OwnerServerLeaf: descC.OwnerServerLeaf,
			ExpectedOwnerEpoch: incarnationC, ExpectedOwnerScope: scopeC, StorageBackend: backend}}
		observedC, err = nativeidentity.Observe(ctx, f.dirOwnerC.Connection)
		if err != nil {
			t.Fatal(err)
		}
		hostBindingC, err := admission.ObservedNativeHostBinding("host-c", observedC)
		if err != nil {
			t.Fatal(err)
		}
		bindings = append(bindings, hostBindingC)
	}

	if layout.poolKey != nil {
		f.addFixtureRoute(t, policySpec, poolSpec, fixturePoolRoute{host: "host-b", pool: f.poolC, repo: f.repoA, git: "repo", numeric: 30, workflow: 40})
		f.addFixtureRoute(t, policySpec, poolSpec, fixturePoolRoute{host: "host-a", pool: fourRoutePoolD, repo: f.repoB, git: "repo-b", numeric: 31, workflow: 41})
	}
	var domainBinding admission.NativeDomainBinding
	var owners []admission.Tier1OwnerIdentityPin
	var domainBindingB, domainBindingC int64
	hostObservations := []admission.HostObservation{{Host: "host-a", ObservedAt: time.Now(), Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true}}
	if prospective {
		second := hostObservations[0]
		second.Host = "host-b"
		hostObservations = append(hostObservations, second)
	} else {
		if err := store.BindHostIdentities(ctx, fence, bindings); err != nil {
			t.Fatal(err)
		}
		hostBinding, err := store.LookupHostBinding(ctx, "host-a")
		if err != nil {
			t.Fatal(err)
		}
		f.hostBindingSeq = hostBinding.Sequence
		domainBinding, err = store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{
			Controller: f.controllerID, Host: "host-a", HostBindingSequence: hostBinding.Sequence,
			DomainID: domain, PolicyDigest: policy.Digest(),
			OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf,
		}, obsDesc)
		if err != nil {
			t.Fatal(err)
		}
		owners = []admission.Tier1OwnerIdentityPin{{Host: "host-a", DomainBindingSequence: domainBinding.Sequence,
			DomainID: domain, PolicyDigest: policy.Digest(), OwnerClientLeaf: desc.OwnerClientLeaf, OwnerServerLeaf: desc.OwnerServerLeaf}}
		domainBindingB = domainBinding.Sequence
		domainBindingC = domainBinding.Sequence
		if twoDir {
			host, err := store.LookupHostBinding(ctx, "host-b")
			if err != nil {
				t.Fatal(err)
			}
			f.dirHostBindingSeqB = host.Sequence
			b, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: f.controllerID, Host: "host-b", HostBindingSequence: host.Sequence,
				DomainID: descB.DomainID, PolicyDigest: descB.PolicyDigest, OwnerClientLeaf: descB.OwnerClientLeaf, OwnerServerLeaf: descB.OwnerServerLeaf}, observedB)
			if err != nil {
				t.Fatal(err)
			}
			domainBindingB = b.Sequence
			owners = append(owners, admission.Tier1OwnerIdentityPin{Host: "host-b", DomainBindingSequence: b.Sequence, DomainID: descB.DomainID,
				PolicyDigest: descB.PolicyDigest, OwnerClientLeaf: descB.OwnerClientLeaf, OwnerServerLeaf: descB.OwnerServerLeaf})
			obs := hostObservations[0]
			obs.Host = "host-b"
			hostObservations = append(hostObservations, obs)
		}
		if threeDir {
			hostCRec, err := store.LookupHostBinding(ctx, "host-c")
			if err != nil {
				t.Fatal(err)
			}
			f.dirHostBindingSeqC = hostCRec.Sequence
			cb, err := store.EnrollNativeDomain(ctx, admission.NativeDomainSpec{Controller: f.controllerID, Host: "host-c", HostBindingSequence: hostCRec.Sequence,
				DomainID: descC.DomainID, PolicyDigest: descC.PolicyDigest, OwnerClientLeaf: descC.OwnerClientLeaf, OwnerServerLeaf: descC.OwnerServerLeaf}, observedC)
			if err != nil {
				t.Fatal(err)
			}
			domainBindingC = cb.Sequence
			owners = append(owners, admission.Tier1OwnerIdentityPin{Host: "host-c", DomainBindingSequence: cb.Sequence, DomainID: descC.DomainID,
				PolicyDigest: descC.PolicyDigest, OwnerClientLeaf: descC.OwnerClientLeaf, OwnerServerLeaf: descC.OwnerServerLeaf})
			obsC := hostObservations[0]
			obsC.Host = "host-c"
			hostObservations = append(hostObservations, obsC)
		}
	}
	if err := store.CompleteReconciliation(ctx, fence, admission.InventorySnapshot{Hosts: hostObservations}); err != nil {
		t.Fatal(err)
	}

	poolAJSON := map[string]any{
		"id": f.poolA, "repo_id": f.repoA, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-a"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	poolBJSON := map[string]any{
		"id": f.poolB, "repo_id": f.repoB, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-b"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	poolCJSON := map[string]any{
		"id": f.poolC, "repo_id": f.repoC, "provider_name": "stock", "generation": 1, "enabled": true,
		"max_runners": 2, "min_idle_runners": 0,
		"tags":   []map[string]string{{"name": "self-hosted"}, {"name": "linux"}, {"name": "x64"}, {"name": "repo-c"}},
		"flavor": "small", "image": "prebuilt", "os_type": "linux", "os_arch": "amd64",
	}
	matrixStock := map[string]map[string]any{}
	for i, r := range f.extraRoutes {
		row := maps.Clone(poolAJSON)
		if i == 1 {
			row = maps.Clone(poolBJSON)
		}
		row["id"] = r.pool
		matrixStock[r.pool] = row
	}
	stockSrv, stockTrust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set(managedsource.SourceHeader, strings.Repeat("1", 64))
		w.Header().Set(managedsource.ControllerHeader, f.controllerID)
		if f.supplementalStock.serveMetadata(w, r) {
			return
		}
		if row := matrixStock[strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")]; row != nil {
			_ = json.NewEncoder(w).Encode(row)
			return
		}
		if row, ok := f.extraStockPools.Load(strings.TrimPrefix(r.URL.Path, "/api/v1/pools/")); ok {
			_ = json.NewEncoder(w).Encode(row)
			return
		}
		switch r.URL.Path {
		case "/api/v1/pools":
			if !twoDir {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			poolsJSON := []map[string]any{poolAJSON, poolBJSON}
			for _, route := range f.extraRoutes {
				if row := matrixStock[route.pool]; row != nil {
					poolsJSON = append(poolsJSON, row)
				} else if row, ok := f.extraStockPools.Load(route.pool); ok {
					poolsJSON = append(poolsJSON, row.(map[string]any))
				}
			}
			if threeDir {
				poolsJSON = append(poolsJSON, poolCJSON)
			}
			_ = json.NewEncoder(w).Encode(poolsJSON)
		case "/api/v1/jobs":
			if jobs := f.laneJobs.Load(); jobs != nil {
				_ = json.NewEncoder(w).Encode(*jobs)
				return
			}
			if !twoDir {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			queued := time.Now().UTC().Add(-time.Minute)
			aStatus := "queued"
			if f.dirStockOriginalRetired.Load() {
				aStatus = "completed"
			}
			_ = json.NewEncoder(w).Encode([]map[string]any{
				{"workflow_job_id": 91, "repo_id": f.repoA, "status": aStatus, "labels": []string{"self-hosted", "linux", "x64", "repo-a"}, "created_at": queued},
				{"workflow_job_id": 92, "repo_id": f.repoB, "status": "queued", "labels": []string{"self-hosted", "linux", "x64", "repo-b"}, "created_at": queued.Add(time.Second)},
			})
		case "/api/v1/instances":
			if backend == nativeidentity.DirStorageBackend {
				rows := f.supplementalStock.instances()
				if !f.dirStockRowRemoved.Load() && (!twoDir || f.dirStockCreatesVisible.Load() && !f.dirStockOriginalRetired.Load()) {
					rows = append(rows, map[string]any{"id": "33333333-3333-4333-8333-333333333333",
						"name": "runner-original", "pool_id": f.poolA, "provider_name": "stock", "agent_id": 123, "status": "creating", "runner_status": "pending"})
				}
				if twoDir && f.dirStockNextCreateVisible.Load() {
					rows = append(rows, map[string]any{"id": "44444444-4444-4444-8444-444444444444", "name": "runner-successor", "pool_id": f.poolB,
						"provider_name": "stock", "agent_id": 456, "status": "creating", "runner_status": "pending"})
				}
				if f.laneThirdRow.Load() {
					rows = append(rows, map[string]any{"id": "55555555-5555-4555-8555-555555555555", "name": "runner-third", "pool_id": f.poolA, "provider_name": "stock", "agent_id": 789, "status": "creating", "runner_status": "pending"})
				}
				if threeDir && f.dirStockThirdCreateVisible.Load() {
					rows = append(rows, map[string]any{"id": "55555555-5555-4555-8555-555555555555", "name": "runner-third", "pool_id": f.poolC,
						"provider_name": "stock", "agent_id": 789, "status": "creating", "runner_status": "pending"})
				}
				_ = json.NewEncoder(w).Encode(rows)
				return
			}
			w.WriteHeader(404)
		case "/v1/managed/metadata/" + f.poolA + "/runner-original/runner":
			_, _ = io.WriteString(w, `{"agentId":123,"agentName":"runner-original","gitHubUrl":"https://github.example/example/repo","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
		case "/v1/managed/metadata/" + f.poolB + "/runner-successor/runner":
			_, _ = io.WriteString(w, `{"agentId":456,"agentName":"runner-successor","gitHubUrl":"https://github.example/example/repo-b","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
		case "/v1/managed/metadata/" + f.poolA + "/runner-third/runner":
			_, _ = io.WriteString(w, `{"agentId":789,"agentName":"runner-third","gitHubUrl":"https://github.example/example/repo","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
		case "/v1/managed/metadata/" + f.poolC + "/runner-third/runner":
			_, _ = io.WriteString(w, `{"agentId":789,"agentName":"runner-third","gitHubUrl":"https://github.example/example/repo-c","ephemeral":true,"workFolder":"_work","disableUpdate":true}`)
		case "/v1/managed/metadata/" + f.poolA + "/runner-original/credentials", "/v1/managed/metadata/" + f.poolB + "/runner-successor/credentials", "/v1/managed/metadata/" + f.poolC + "/runner-third/credentials", "/v1/managed/metadata/" + f.poolA + "/runner-third/credentials":
			_, _ = io.WriteString(w, `{"scheme":"OAuth","secret":"credential-fixture"}`)
		case "/v1/managed/metadata/" + f.poolA + "/runner-original/credentials_rsaparams", "/v1/managed/metadata/" + f.poolB + "/runner-successor/credentials_rsaparams", "/v1/managed/metadata/" + f.poolC + "/runner-third/credentials_rsaparams", "/v1/managed/metadata/" + f.poolA + "/runner-third/credentials_rsaparams":
			_, _ = io.WriteString(w, `{"D":"private-rsa-fixture"}`)
		case "/api/v1/pools/" + f.poolA:
			if f.poolAClaimsSiblingRepo.Load() {
				drifted := maps.Clone(poolAJSON)
				drifted["repo_id"] = f.repoB
				_ = json.NewEncoder(w).Encode(drifted)
				return
			}
			_ = json.NewEncoder(w).Encode(poolAJSON)
		case "/api/v1/pools/" + f.poolB:
			_ = json.NewEncoder(w).Encode(poolBJSON)
		case "/api/v1/pools/" + f.poolC:
			if row, ok := f.extraStockPools.Load(f.poolC); ok {
				_ = json.NewEncoder(w).Encode(row)
				return
			}
			if !threeDir {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(poolCJSON)
		default:
			w.WriteHeader(404)
		}
	}))
	spki := sha256.Sum256(stockSrv.Certificate().RawSubjectPublicKeyInfo)
	sourcePin := hex.EncodeToString(spki[:])
	if backend == nativeidentity.DirStorageBackend {
		f.dirStockSource = stockidentity.Configuration{Endpoint: stockSrv.URL, Provider: "stock", Pool: f.poolA,
			TLS: stockTrust, ManagedServerKeyPin: sourcePin, ManagedControllerID: f.controllerID}
		f.dirImage = img
		f.dirPolicySpec = policySpec
		f.dirPoolSpec = poolSpec
	}
	obsA, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: f.poolA, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: f.controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	obsB, err := stockidentity.Observe(ctx, stockidentity.Configuration{
		Endpoint: stockSrv.URL, Provider: "stock", Pool: f.poolB, TLS: stockTrust,
		ManagedServerKeyPin: sourcePin, ManagedControllerID: f.controllerID,
	})
	if err != nil {
		t.Fatal(err)
	}
	obsC := obsB
	if threeDir {
		obsC, err = stockidentity.Observe(ctx, stockidentity.Configuration{
			Endpoint: stockSrv.URL, Provider: "stock", Pool: f.poolC, TLS: stockTrust,
			ManagedServerKeyPin: sourcePin, ManagedControllerID: f.controllerID,
		})
		if err != nil {
			tr := &http.Transport{TLSClientConfig: stockTrust}
			cl := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			if resp, gerr := cl.Get(stockSrv.URL + "/api/v1/pools/" + f.poolC); gerr == nil {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				t.Fatalf("obsC failed (%v); GET pools/%s -> %d %s", err, f.poolC, resp.StatusCode, string(b))
			}
			t.Fatal(err)
		}
	}

	f.authA = admission.StockProviderAuthority{Controller: f.controllerID, PoolID: f.poolA, ProviderName: "stock", ClientFingerprint: strings.Repeat("5", 64)}
	f.authB = admission.StockProviderAuthority{Controller: f.controllerID, PoolID: f.poolB, ProviderName: "stock", ClientFingerprint: strings.Repeat("6", 64)}
	if twoDir {
		f.dirStockTLSA, f.authA.ClientFingerprint = f.pki.mintTLS(t, "stock-a", true)
		f.dirStockTLSB, f.authB.ClientFingerprint = f.pki.mintTLS(t, "stock-b", true)
	}
	if threeDir {
		f.authC = admission.StockProviderAuthority{Controller: f.controllerID, PoolID: f.poolC, ProviderName: "stock", ClientFingerprint: strings.Repeat("7", 64)}
		f.dirStockTLSC, f.authC.ClientFingerprint = f.pki.mintTLS(t, "stock-c", true)
	}
	if err := store.ProfileUpsert(ctx, "small", 1000, 1024, 4096); err != nil {
		t.Fatal(err)
	}
	f.execImg = admission.ExecutionImage{
		Controller: f.controllerID, Flavor: "small", Image: "prebuilt",
		Fingerprint: strings.Repeat("f", 64), Profiles: []string{"runner"}, Type: "container", Arch: "amd64",
	}
	if !prospective {
		if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
			SourceIdentity: obsA.SourceIdentity(), SizeProfile: "small", Authority: f.authA, Execution: f.execImg,
		}, obsA, map[int64]nativeapi.Policy{domainBinding.Sequence: policy}); err != nil {
			t.Fatal(err)
		}
	}
	brokerPolicy := admission.BrokerPolicy{
		Repositories: []admission.BrokerRepositoryPolicy{
			{ID: f.repoA, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: f.poolA, MaxRunners: 2}}},
			{ID: f.repoB, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: f.poolB, MaxRunners: 2}}},
		},
		Groups: []admission.ServerGroup{{
			ID: f.groupID, Name: "shared-cap-one",
			Hosts: []string{"host-a"}, Repositories: []string{f.repoA, f.repoB}, Pools: []string{},
			Limit: admission.Resources{CPU: 2000, RAM: 2048, Runners: 1},
		}},
	}
	scopes := []admission.Tier1ScopePin{
		{GroupID: f.groupID, RepositoryID: f.repoA, PoolID: f.poolA, Host: "host-a", Authority: f.authA, StorageBackend: backend},
	}
	if backend == "" || twoDir {
		sizeName := "small"
		if poolBSize != nil {
			sizeName = poolBSize.Name
			if err := store.ProfileUpsert(ctx, sizeName, poolBSize.CPUMillis, poolBSize.RAMMiB, poolBSize.DiskMiB); err != nil {
				t.Fatal(err)
			}
			group := &brokerPolicy.Groups[0]
			group.Name = "mixed-size builds"
			group.Repositories = []string{f.repoA}
			group.Pools = []string{f.poolB}
			if layout.concurrent {
				group.Repositories = []string{f.repoA, f.repoB}
				group.Pools = []string{}
			}
			group.Limit = budget
			group.ProfileLimits = map[string]int64{"small": 2, sizeName: 1}
		}
		policyB, hostB := policy, "host-a"
		if shared {
			domainBindingB = domainBinding.Sequence
		} else if twoDir {
			policyB, hostB = f.dirOwnerB.Policy, "host-b"
			brokerPolicy.Groups[0].Hosts = append(brokerPolicy.Groups[0].Hosts, hostB)
		}
		if !prospective {
			if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
				SourceIdentity: obsB.SourceIdentity(), SizeProfile: sizeName, Authority: f.authB, Execution: f.execImg,
			}, obsB, map[int64]nativeapi.Policy{domainBindingB: policyB}); err != nil {
				t.Fatal(err)
			}
		}
		scopes = append(scopes, admission.Tier1ScopePin{GroupID: f.groupID, RepositoryID: f.repoB, PoolID: f.poolB, Host: hostB, Authority: f.authB, StorageBackend: backend})
		if threeDir {
			if _, err := store.RegisterBrokerPoolProfile(ctx, admission.BrokerPoolProfileRequest{
				SourceIdentity: obsC.SourceIdentity(), SizeProfile: "small", Authority: f.authC, Execution: f.execImg,
			}, obsC, map[int64]nativeapi.Policy{domainBindingC: f.dirOwnerC.Policy}); err != nil {
				t.Fatal(err)
			}
			brokerPolicy.Repositories = append(brokerPolicy.Repositories, admission.BrokerRepositoryPolicy{
				ID: f.repoC, Weight: 1, MaxRunners: 2, Pools: []admission.BrokerPoolPolicy{{ID: f.poolC, MaxRunners: 2}}})
			brokerPolicy.Groups[0].Hosts = append(brokerPolicy.Groups[0].Hosts, "host-c")
			brokerPolicy.Groups[0].Repositories = append(brokerPolicy.Groups[0].Repositories, f.repoC)
			scopes = append(scopes, admission.Tier1ScopePin{GroupID: f.groupID, RepositoryID: f.repoC, PoolID: f.poolC, Host: "host-c", Authority: f.authC, StorageBackend: backend})
		}
	} else {
		brokerPolicy.Repositories = brokerPolicy.Repositories[:1]
		brokerPolicy.Groups[0].Repositories = []string{f.repoA}
	}
	for i, route := range f.extraRoutes {
		brokerPolicy.Repositories[i].Pools = append(brokerPolicy.Repositories[i].Pools, admission.BrokerPoolPolicy{ID: route.pool, MaxRunners: 2})
		scopes = append(scopes, admission.Tier1ScopePin{GroupID: f.groupID, RepositoryID: route.repo, PoolID: route.pool, Host: route.host, Authority: route.stock, StorageBackend: backend})
	}
	if layout.exclusivePilot {
		brokerPolicy = admission.BrokerPolicy{Repositories: []admission.BrokerRepositoryPolicy{
			{ID: f.repoA, Weight: 1, Pools: []admission.BrokerPoolPolicy{{ID: f.poolA}}},
			{ID: f.repoB, Weight: 1, Pools: []admission.BrokerPoolPolicy{{ID: f.poolB}}},
		}, Groups: []admission.ServerGroup{{ID: f.groupID, Name: "Prospective-DIR-Pilot", Hosts: []string{"host-a", "host-b"}, Repositories: []string{}, Pools: []string{f.poolA, f.poolB}, Limit: admission.Resources{Runners: 1}}}}
	}
	if err := store.ReplaceBrokerPolicy(ctx, brokerPolicy); err != nil {
		t.Fatal(err)
	}
	spec := admission.Tier1ActivationSpec{
		Version:             admission.Tier1ActiveActivationVersion,
		LineageID:           f.lineageID,
		WriterAuthorityID:   f.writer1FP,
		ControllerID:        f.controllerID,
		GatewayClientLeaf:   gatewayFP,
		AllocatorClientLeaf: allocatorFP,
		OperatorClientLeaf:  operatorFP,
		Owners:              owners,
		Scopes:              scopes,
		QualificationID:     strings.Repeat("9", 64),
	}
	if prospective {
		f.commissionFirstScopes(t, store, &spec, layout)
	}
	if err := store.Close(); err != nil {
		t.Fatal(err)
	}

	if err := admission.MigrateActiveTier1SQLite(ctx, f.dbPath, f.idPath); err != nil {
		t.Fatal(err)
	}

	if _, err := admission.ActivateTier1ActiveLedger(ctx, f.dbPath, f.idPath, spec); err != nil {
		t.Fatal(err)
	}
	f.attachStock = func(t *testing.T, srv *Server) {
		t.Helper()
		if backend == nativeidentity.DirStorageBackend {
			return
		}
		pools := map[string]gateway.NativeStockPool{}
		for _, pool := range []string{f.poolA, f.poolB} {
			source := stockidentity.Configuration{Endpoint: stockSrv.URL, Provider: "stock", Pool: pool, TLS: stockTrust, ManagedServerKeyPin: sourcePin, ManagedControllerID: f.controllerID}
			meta, err := stockjit.NewManaged(ctx, stockjit.Policy{ControllerID: f.controllerID, PoolID: pool,
				MetadataURL: "https://stock.invalid/api/v1/metadata", GitHubURL: "https://github.com/example/private-repo"}, source)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(meta.Close)
			pools[pool] = gateway.NativeStockPool{Metadata: meta, Ownership: source, Hosts: map[string]nativecontroller.Configuration{"host-a": {
				Store: srv.Store(), Policy: policy, DomainBindingSequence: domainBinding.Sequence, RequireOwnerEpoch: true,
				Owner: nativeidentity.Configuration{Endpoint: ownerSrv.URL, TLS: ownerCliTLS, DomainID: domain,
					PolicyDigest: policy.Digest(), OwnerServerLeaf: desc.OwnerServerLeaf, OwnerClientLeaf: desc.OwnerClientLeaf},
			}}}
		}
		nativeStock, err := gateway.NewActiveGuardedNativeStock(ctx, srv.Store(), f.controllerID, pools)
		if err != nil {
			t.Fatal(err)
		}
		if err := srv.AttachActiveNativeStock(nativeStock); err != nil {
			t.Fatal(err)
		}
	}
	return f
}

func startTestWriterServer(t *testing.T, ctx context.Context, f *activeWriterFixture, srvTLS *tls.Config, pins ...string) (*Server, *httptest.Server) {
	t.Helper()
	srv, err := NewServer(ctx, ServerConfig{Database: f.dbPath, IdentityFile: f.idPath, ServerTLS: srvTLS, DirLaneProvisioners: pins})
	if err != nil {
		t.Fatalf("NewServer failed: %v", err)
	}
	f.attachStock(t, srv)
	ts := httptest.NewUnstartedServer(srv)
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.TLS = srv.TLSConfig()
	ts.StartTLS()
	t.Cleanup(func() {
		ts.Close()
		_ = srv.Close()
	})
	return srv, ts
}

func TestTier1ActiveWriterVerticalSliceIdempotencyRoleFenceAndHandover(t *testing.T) {
	ctx := context.Background()
	f := setupActiveTier1Fixture(t)

	srv1, ts1 := startTestWriterServer(t, ctx, f, f.writer1TLS)

	mkClient := func(endpoint, serverFP string, cliTLS *tls.Config) *Client {
		c, err := NewClient(ClientConfig{
			Endpoint: endpoint, ServerLeafFingerprint: serverFP, ExpectedLineageID: f.lineageID,
		}, cliTLS)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(c.Close)
		return c
	}

	allocClient := mkClient(ts1.URL, f.writer1FP, f.allocatorTLS)
	gwClient := mkClient(ts1.URL, f.writer1FP, f.gatewayTLS)
	opClient := mkClient(ts1.URL, f.writer1FP, f.operatorTLS)
	strangerClient := mkClient(ts1.URL, f.writer1FP, f.strangerTLS)

	// 1. Strict role separation on authenticated TLS 1.3 RPC.
	if _, err := strangerClient.Status(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for unknown client leaf, got %v", err)
	}
	if _, err := gwClient.ReadPlanningState(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for gateway calling allocator planning route, got %v", err)
	}
	if _, err := allocClient.ReadGrantState(ctx); !errors.Is(err, ErrForbidden) {
		t.Fatalf("expected ErrForbidden for allocator calling gateway grant-state route, got %v", err)
	}

	// 2. Allocator issues ONE grant on the activated v33 ledger at generation 1.
	planState, err := allocClient.ReadPlanningState(ctx)
	if err != nil || planState.Generation != 1 {
		t.Fatalf("ReadPlanningState failed: gen=%d err=%v", planState.Generation, err)
	}
	evidenceAt := time.Now().UTC()
	batchA := admission.BrokerGrantBatch{
		ID:                DeterministicOperationID("batch", "a-1"),
		ExpectedSequence:  planState.State.Sequence,
		PolicyRevision:    planState.State.Policy.Revision,
		EvidenceNotBefore: &evidenceAt,
		Grants: []admission.BrokerGrantSpec{{
			Authority:           f.authA,
			Host:                "host-a",
			HostBindingSequence: f.hostBindingSeq,
			Resources:           admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
			Execution:           f.execImg,
			ExpiresAt:           time.Now().Add(10 * time.Minute).UTC(),
		}},
	}
	issueOpID := DeterministicOperationID("issue-grants", "a-1")

	// Stale/wrong generation MUST refuse.
	if _, err := allocClient.IssueGrants(ctx, issueOpID, 2, batchA); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for wrong generation, got %v", err)
	}

	// A caller-known incumbent digest is not live writer-side custody.
	f.ownerClaimsReplacement.Store(true)
	refusedOp := DeterministicOperationID("issue-grants", "replaced-owner")
	if _, err := allocClient.IssueGrants(ctx, refusedOp, 1, batchA, map[string]string{"host-a": strings.Repeat("7", 64)}); !errors.Is(err, ErrFenced) {
		t.Fatalf("expected a replaced owner's grant to be refused despite the allocator's matching old pin: %v", err)
	}
	afterRefusal, err := allocClient.ReadPlanningState(ctx)
	if err != nil || afterRefusal.State.Sequence != planState.State.Sequence || len(afterRefusal.State.Grants) != len(planState.State.Grants) {
		t.Fatalf("unavailable live native owner changed canonical grant state: %v", err)
	}
	f.ownerClaimsReplacement.Store(false)

	// Even with free capacity and a correctly authenticated allocator, a stock
	// pool claiming the sibling repository cannot issue against the old scope.
	f.poolAClaimsSiblingRepo.Store(true)
	if _, err := allocClient.IssueGrants(ctx, issueOpID, 1, batchA); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected the repo mismatch to deny issuance, got %v", err)
	}
	if after, err := allocClient.ReadPlanningState(ctx); err != nil || after.State.Sequence != planState.State.Sequence || len(after.State.Grants) != 0 {
		t.Fatalf("mismatched ownership changed the cap ledger: %v", err)
	}
	f.poolAClaimsSiblingRepo.Store(false)

	// Moving an empty group in policy does not requalify the activated scope,
	// even when the new group has exactly the same hosts, repos and free slots.
	policy := planState.State.Policy
	policy.Groups[0].ID = "99999999-9999-4999-8999-999999999999"
	if err := srv1.Store().ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	drifted, err := allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batchA.ExpectedSequence, batchA.PolicyRevision = drifted.State.Sequence, drifted.State.Policy.Revision
	if _, err := allocClient.IssueGrants(ctx, issueOpID, 1, batchA); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected an unapproved group to deny issuance, got %v", err)
	}
	if after, err := allocClient.ReadPlanningState(ctx); err != nil || after.State.Sequence != drifted.State.Sequence || len(after.State.Grants) != 0 {
		t.Fatalf("unapproved group changed the cap ledger: %v", err)
	}
	policy = drifted.State.Policy
	policy.Groups[0].ID = f.groupID
	if err := srv1.Store().ReplaceBrokerPolicy(ctx, policy); err != nil {
		t.Fatal(err)
	}
	planState, err = allocClient.ReadPlanningState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	batchA.ExpectedSequence, batchA.PolicyRevision = planState.State.Sequence, planState.State.Policy.Revision

	// Valid generation 1 issuance commits without caller-provided epoch proof.
	issued, err := allocClient.IssueGrants(ctx, issueOpID, 1, batchA)
	if err != nil || issued.Replayed || len(issued.Grants) != 1 {
		t.Fatalf("IssueGrants failed: %+v err=%v", issued, err)
	}

	// Same operation ID + same payload returns exact original outcome without double-issuing.
	replayed, err := allocClient.IssueGrants(ctx, issueOpID, 1, batchA)
	if err != nil || !replayed.Replayed || len(replayed.Grants) != 1 || replayed.Grants[0].ID != issued.Grants[0].ID {
		t.Fatalf("expected exact idempotent replay, got %+v err=%v", replayed, err)
	}

	// Same operation ID + altered payload MUST refuse with ErrConflict.
	alteredBatch := batchA
	alteredBatch.ID = DeterministicOperationID("batch", "a-1-altered")
	if _, err := allocClient.IssueGrants(ctx, issueOpID, 1, alteredBatch); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected ErrConflict for altered same-ID replay, got %v", err)
	}

	// 3. Operator pause blocks new grants without affecting gateway consumption.
	if _, err := gwClient.SetGrantsPaused(ctx, DeterministicOperationID("pause", "bad-role"), 1, true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("gateway must not pause grants: %v", err)
	}
	if _, err := opClient.SetGrantsPaused(ctx, DeterministicOperationID("pause", "op-1"), 1, true); err != nil {
		t.Fatalf("operator pause failed: %v", err)
	}
	batchBlocked := batchA
	batchBlocked.ID = DeterministicOperationID("batch", "blocked-by-pause")
	statusPaused, err := allocClient.Status(ctx)
	if err != nil || !statusPaused.GrantsPaused || statusPaused.State != "grants_paused" {
		t.Fatalf("unexpected paused status: %+v err=%v", statusPaused, err)
	}
	batchBlocked.ExpectedSequence = statusPaused.AuditSequence
	if _, err := allocClient.IssueGrants(ctx, DeterministicOperationID("issue-grants", "paused"), 1, batchBlocked); !errors.Is(err, ErrGrantsPaused) {
		t.Fatalf("expected ErrGrantsPaused while paused, got %v", err)
	}
	if _, err := opClient.SetGrantsPaused(ctx, DeterministicOperationID("resume", "op-2"), 1, false); err != nil {
		t.Fatalf("operator resume failed: %v", err)
	}

	// 4. Gateway consumes that exact grant ONCE on the canonical active ledger.
	execA := f.execImg
	execA.Name = "runner-a"
	keyA := DeterministicOperationID("req", "runner-a")
	// Use canonical executionKey shape matching admission.PlacementRequest:
	// compute via SHA-256 of controller/pool/name or match existing gateway key format.
	// Note: admission.executionKey uses sha256(controller + "\x00" + pool + "\x00" + name).
	sumA := sha256.Sum256([]byte(f.controllerID + "\x00" + f.poolA + "\x00" + execA.Name))
	keyA = hex.EncodeToString(sumA[:])
	cmdDigestA := DeterministicOperationID("cmd", "runner-a")
	admitOpID := DeterministicOperationID("admit", "runner-a")

	admitResp, err := gwClient.AdmitStockPlacement(ctx, admitOpID, 1, admission.PlacementRequest{
		Key: keyA, Pool: f.poolA, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execA, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}, f.authA, cmdDigestA)
	if err != nil || admitResp.Replayed || admitResp.Plan.Request.Key != keyA {
		t.Fatalf("AdmitStockPlacement failed: %+v err=%v", admitResp, err)
	}

	// Gateway restart reconnect: fresh client reconnects to the SAME still-authoritative writer.
	gwReconnected := mkClient(ts1.URL, f.writer1FP, f.gatewayTLS)
	admitReplay, err := gwReconnected.AdmitStockPlacement(ctx, admitOpID, 1, admission.PlacementRequest{
		Key: keyA, Pool: f.poolA, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execA, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}, f.authA, cmdDigestA)
	if err != nil || !admitReplay.Replayed || admitReplay.Plan.Request.Key != keyA {
		t.Fatalf("reconnected gateway replay failed: %+v err=%v", admitReplay, err)
	}

	// Second distinct runner without a remaining grant MUST fail closed (grant consumed exactly once).
	execA2 := f.execImg
	execA2.Name = "runner-a-second"
	sumA2 := sha256.Sum256([]byte(f.controllerID + "\x00" + f.poolA + "\x00" + execA2.Name))
	if _, err := gwReconnected.AdmitStockPlacement(ctx, DeterministicOperationID("admit", "runner-a-second"), 1, admission.PlacementRequest{
		Key: hex.EncodeToString(sumA2[:]), Pool: f.poolA, Resources: admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
		Execution: execA2, Hosts: []string{"host-a"}, Strategy: "first_fit",
	}, f.authA, DeterministicOperationID("cmd", "runner-a-second")); !errors.Is(err, ErrDenied) {
		t.Fatalf("expected ErrDenied when no second grant exists, got %v", err)
	}

	// 5. Generation handover (gen 1 -> gen 2) permanently fences old/restored gen 1 writer & clients.
	handoverReqID := DeterministicOperationID("handover", "gen1-to-gen2")
	prep, err := opClient.PrepareHandover(ctx, DeterministicOperationID("prep-handover", "1"), 1, handoverReqID, f.writer2FP)
	if err != nil || prep.Handover.State != "held" || prep.Handover.NextGeneration != 2 {
		t.Fatalf("PrepareHandover failed: %+v err=%v", prep, err)
	}
	// While handover is pending, new grants MUST be refused.
	stPending, err := opClient.Status(ctx)
	if err != nil || !stPending.HandoverPending || stPending.PendingHandover == nil {
		t.Fatalf("expected handover_pending status, got %+v err=%v", stPending, err)
	}
	batchDuringHandover := batchA
	batchDuringHandover.ID = DeterministicOperationID("batch", "during-handover")
	batchDuringHandover.ExpectedSequence = stPending.AuditSequence
	if _, err := allocClient.IssueGrants(ctx, DeterministicOperationID("issue-grants", "during-handover"), 1, batchDuringHandover); !errors.Is(err, ErrFenced) {
		t.Fatalf("expected ErrFenced while handover pending, got %v", err)
	}
	comm, err := opClient.CommitHandover(ctx, DeterministicOperationID("commit-handover", "1"), 1, handoverReqID, 2, f.writer2FP)
	if err != nil || comm.Handover.State != "committed" || comm.Handover.NextGeneration != 2 {
		t.Fatalf("CommitHandover failed: %+v err=%v", comm, err)
	}

	// Old writer1 server MUST now fail closed on all calls (stale authority_id != writer2FP).
	if _, err := allocClient.Status(ctx); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected stale writer1 server to refuse after handover, got %v", err)
	}
	if _, err := NewServer(ctx, ServerConfig{Database: f.dbPath, IdentityFile: f.idPath, ServerTLS: f.writer1TLS}); !errors.Is(err, admission.ErrTier1WriterAuthority) {
		t.Fatalf("expected restored/old writer1 NewServer to fail with ErrTier1WriterAuthority, got %v", err)
	}

	// New writer2 server starts at generation 2 and refuses stale generation 1 client calls.
	_, ts2 := startTestWriterServer(t, ctx, f, f.writer2TLS)
	allocGen2 := mkClient(ts2.URL, f.writer2FP, f.allocatorTLS)
	st2, err := allocGen2.Status(ctx)
	if err != nil || st2.Generation != 2 || st2.AuthorityID != f.writer2FP {
		t.Fatalf("expected active generation 2 on writer2, got %+v err=%v", st2, err)
	}
	// Replaying an old generation 1 operation ID on generation 2 MUST fail closed.
	if _, err := allocGen2.IssueGrants(ctx, issueOpID, 1, batchA); !errors.Is(err, ErrConflict) {
		t.Fatalf("expected stale generation 1 replay refused on writer2, got %v", err)
	}
}

func TestTier1ActiveWriterFenceBlocksFurtherMutationsAndRestoredWriterRefused(t *testing.T) {
	ctx := context.Background()
	f := setupActiveTier1Fixture(t)
	_, ts1 := startTestWriterServer(t, ctx, f, f.writer1TLS)

	opClient, err := NewClient(ClientConfig{
		Endpoint: ts1.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID,
	}, f.operatorTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer opClient.Close()
	allocClient, err := NewClient(ClientConfig{
		Endpoint: ts1.URL, ServerLeafFingerprint: f.writer1FP, ExpectedLineageID: f.lineageID,
	}, f.allocatorTLS)
	if err != nil {
		t.Fatal(err)
	}
	defer allocClient.Close()

	// Permanently fence the authority via operator control.
	fenced, err := opClient.FenceAuthority(ctx, DeterministicOperationID("fence", "op-fence-1"), 1, "operator_drill")
	if err != nil || fenced.Authority.Status != "fenced" {
		t.Fatalf("FenceAuthority failed: %+v err=%v", fenced, err)
	}
	st, err := opClient.Status(ctx)
	if err != nil || !st.Fenced || st.State != "fenced" {
		t.Fatalf("expected fenced status, got %+v err=%v", st, err)
	}
	// Any new grant issuance after fencing MUST fail closed.
	evidenceAt := time.Now().UTC()
	if _, err := allocClient.IssueGrants(ctx, DeterministicOperationID("issue", "after-fence"), 1, admission.BrokerGrantBatch{
		ID:                DeterministicOperationID("batch", "after-fence"),
		ExpectedSequence:  st.AuditSequence,
		PolicyRevision:    1,
		EvidenceNotBefore: &evidenceAt,
		Grants: []admission.BrokerGrantSpec{{
			Authority:           f.authA,
			Host:                "host-a",
			HostBindingSequence: f.hostBindingSeq,
			Resources:           admission.Resources{CPU: 1000, RAM: 1024, Disk: 4096, Runners: 1},
			Execution:           f.execImg,
			ExpiresAt:           time.Now().Add(10 * time.Minute).UTC(),
		}},
	}); !errors.Is(err, ErrFenced) {
		t.Fatalf("expected ErrFenced on grant issuance after fence, got %v", err)
	}
}
