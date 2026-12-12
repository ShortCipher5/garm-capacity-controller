//go:build linux

package nativeapi

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/protectedboot"
)

func TestBootstrapMetadataRejectsAliasesAndWrongPermissions(t *testing.T) {
	h := http.Header{}
	for k, v := range map[string]string{"X-Incus-uid": "0", "X-Incus-gid": "0", "X-Incus-mode": "0600", "X-Incus-type": "file"} {
		h.Set(k, v)
	}
	if !rootFileHeaders(h) {
		t.Fatal("valid")
	}
	h.Add("X-Incus-uid", "0")
	if rootFileHeaders(h) {
		t.Fatal("duplicate")
	}
	h.Set("X-Incus-uid", "0")
	h.Set("X-Incus-mode", "0644")
	if rootFileHeaders(h) {
		t.Fatal("leaky")
	}
	h.Set("X-Incus-type", "directory")
	h.Set("X-Incus-mode", "0755")
	if !rootDirectory(h) {
		t.Fatal("directory")
	}
	h.Set("X-Incus-mode", "0777")
	if rootDirectory(h) {
		t.Fatal("writable parent")
	}
	h.Set("X-Incus-type", "symlink")
	h.Set("X-Incus-mode", "0700")
	if rootDirectory(h) {
		t.Fatal("symlink")
	}
}
func TestBootstrapZeroInputsNeverWrite(t *testing.T) {
	var c *Client
	if _, e := c.DeliverBootstrap(t.Context(), Prepared{}, ""); e == nil {
		t.Fatal("zero")
	}
	if (BootstrapFiles{}).Valid() {
		t.Fatal("zero receipt")
	}
}

func TestDeliverBootstrapWritesAndVerifiesMediationCAAndManifest(t *testing.T) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: "garm-dir-mediation-test"},
		NotBefore:                   now.Add(-time.Minute),
		NotAfter:                    now.Add(time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"actions.githubusercontent.com"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	caSHA := protectedboot.Hash(certPEM)
	files := map[string]string{
		"bin/Runner.Listener":     strings.Repeat("1", 64),
		"bin/Runner.Listener.dll": strings.Repeat("2", 64),
	}
	rawFiles, _ := json.Marshal(files)
	img := protectedboot.ImageDescriptor{
		InitSHA256:     strings.Repeat("3", 64),
		LauncherSHA256: strings.Repeat("4", 64),
		BundleDigest:   protectedboot.Hash(rawFiles),
		RunnerRelease:  protectedboot.PinnedRunnerRelease,
		UID:            1001,
		GID:            1001,
		Files:          files,
	}
	jitRaw, _ := json.Marshal(map[string]string{
		".runner":                base64.StdEncoding.EncodeToString([]byte(`{"agentId":123,"agentName":"runner-med-test","workFolder":"_work","ephemeral":true,"disableUpdate":true}`)),
		".credentials":           base64.StdEncoding.EncodeToString([]byte(`{"scheme":"OAuth"}`)),
		".credentials_rsaparams": base64.StdEncoding.EncodeToString([]byte(`{"d":"x"}`)),
	})
	payload := protectedboot.Payload{
		Version:    protectedboot.Version,
		RunnerName: "runner-med-test",
		Image:      img,
		JIT:        base64.StdEncoding.EncodeToString(jitRaw),
		Mediation: &protectedboot.ControlPlaneMediation{
			ProxyURL:            "http://10.200.1.1:9448",
			CAPath:              protectedboot.ControlPlaneCAPath,
			CASHA256:            caSHA,
			CAPEM:               string(certPEM),
			ProtocolProfile:     protectedboot.PinnedRunnerProtocolProfile,
			RunnerArch:          "x64",
			RunnerArchiveSHA256: protectedboot.PinnedRunnerArchiveSHA256LinuxX64,
			WorkflowLane:        protectedboot.WorkflowLaneControlledTest,
			AllowedWorkflowIDs:  []int64{40},
			ControlPlaneHosts:   []string{"broker.actions.githubusercontent.com", "pipelines.actions.githubusercontent.com"},
			NoProxy:             "localhost,127.0.0.1",
		},
	}
	userData, err := json.Marshal(payload)
	if err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	stored := map[string][]byte{}
	modes := map[string]string{}
	var order []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Query().Get("path")
		mu.Lock()
		defer mu.Unlock()
		switch r.Method {
		case http.MethodHead:
			if p == "/etc" || p == "/etc/garm-capacity" {
				w.Header().Set("X-Incus-uid", "0")
				w.Header().Set("X-Incus-gid", "0")
				w.Header().Set("X-Incus-mode", "0755")
				w.Header().Set("X-Incus-type", "directory")
				w.WriteHeader(http.StatusOK)
				return
			}
			if _, ok := stored[p]; !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
		case http.MethodPost:
			body, _ := io.ReadAll(r.Body)
			stored[p] = body
			modes[p] = r.Header.Get("X-Incus-mode")
			order = append(order, p)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"type":"sync","status_code":200}`))
		case http.MethodGet:
			body, ok := stored[p]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("X-Incus-uid", "0")
			w.Header().Set("X-Incus-gid", "0")
			w.Header().Set("X-Incus-mode", modes[p])
			w.Header().Set("X-Incus-type", "file")
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	poolSpec := Pool{
		Flavor: "small", Image: "prebuilt", Fingerprint: strings.Repeat("f", 64),
		Type: "container", Arch: "amd64", ExpectedProfiles: []string{"runner"},
		StoragePool: "storage", Bridge: "bridge", ProtectedImage: &img,
	}
	pol, err := NewGuardedDirPolicy(PolicySpec{
		Version:        GuardedDirPolicyVersion,
		Controller:     "ctrl-1",
		Host:           "host-a",
		DomainID:       strings.Repeat("d", 64),
		NativeSHA256:   strings.Repeat("b", 64),
		LauncherSHA256: strings.Repeat("c", 64),
		ServerVersion:  "7.0.2",
		EgressDigest:   strings.Repeat("8", 64),
		Pools:          map[string]Pool{"pool-a": poolSpec},
	})
	if err != nil {
		t.Fatal(err)
	}
	rt := roundTripFunc(func(req *http.Request) (*http.Response, error) {
		cloned := req.Clone(req.Context())
		cloned.URL.Scheme = "http"
		cloned.URL.Host = strings.TrimPrefix(srv.URL, "http://")
		return http.DefaultTransport.RoundTrip(cloned)
	})
	client := &Client{policy: pol, http: &http.Client{Transport: rt}}
	resID := "12345678-1234-4234-9234-123456789002"
	prep := Prepared{name: "runner-med-test", allocation: Allocation{Fingerprint: strings.Repeat("f", 64)}}
	bf, err := client.deliverBootstrap(t.Context(), prep, resID, string(userData), func() (string, error) { return resID, nil })
	if err != nil || !bf.Valid() {
		t.Fatalf("deliverBootstrap with mediation failed: bf=%+v err=%v", bf, err)
	}
	if len(order) != 3 || order[0] != protectedboot.ControlPlaneCAPath || order[1] != protectedboot.ManifestPath || order[2] != protectedboot.JITPath {
		t.Fatalf("unexpected delivery order: %v", order)
	}
	if modes[protectedboot.ControlPlaneCAPath] != "0444" || !bytes.Equal(stored[protectedboot.ControlPlaneCAPath], certPEM) {
		t.Fatalf("delivered mediation CA mode=%q or bytes mismatch", modes[protectedboot.ControlPlaneCAPath])
	}
	var deliveredManifest protectedboot.Manifest
	if err := json.Unmarshal(stored[protectedboot.ManifestPath], &deliveredManifest); err != nil {
		t.Fatalf("invalid delivered launch.json: %v", err)
	}
	if deliveredManifest.Mediation == nil || deliveredManifest.Mediation.CASHA256 != caSHA || deliveredManifest.Mediation.ProxyURL != "http://10.200.1.1:9448" {
		t.Fatalf("delivered launch.json missing bound mediation: %+v", deliveredManifest.Mediation)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
