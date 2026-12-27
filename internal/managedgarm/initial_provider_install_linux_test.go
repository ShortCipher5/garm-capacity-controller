package managedgarm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func initialClientFixture(t *testing.T, serial int64) ([]byte, []byte, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: "initial-test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: pk}), hashBytes(der)
}
func initialStageFixture(t *testing.T) (InitialProviderTransitionConfig, map[string][]byte, map[string][]byte) {
	t.Helper()
	spec, _ := topologyFixture()
	spec.RequireUnpublishedIngress = true
	spec.GuardedDirStagedGateway = true
	cert, key, pin, err := stockTLSMaterial(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	spec.GarmServerFingerprint = pin
	gateway, _, gatewayPin, err := stockTLSMaterial(time.Now().UTC())
	if err != nil {
		t.Fatal(err)
	}
	p := InitialProviderTransitionConfig{Boundary: spec, Providers: []string{"provider-a", "provider-b"}, BridgeSHA256: strings.Repeat("a", 64), RoleLeafPins: map[string]string{}, InternalNetworkID: strings.Repeat("e", 64), GatewayServerLeafSHA256: gatewayPin}
	base := map[string][]byte{"garm.toml": []byte(managedStockConfiguration(strings.Repeat("a", 64), strings.Repeat("b", 32))), "api-cert.pem": cert, "api-key.pem": key}
	tlsFiles := map[string][]byte{"gateway-server-cert.pem": gateway}
	var serial int64 = 1
	for _, name := range p.Providers {
		for _, role := range []string{"maintenance", "stock"} {
			pc, pk, pin := initialClientFixture(t, serial)
			serial++
			prefix := "provider-" + name + "-" + role + "-"
			tlsFiles[prefix+"ca.pem"] = gateway
			tlsFiles[prefix+"cert.pem"] = pc
			tlsFiles[prefix+"key.pem"] = pk
			p.RoleLeafPins[name+"-"+role] = pin
		}
	}
	return p, base, tlsFiles
}
func TestInitialProviderStageCanonicalNativeAndExactLeafPins(t *testing.T) {
	p, base, files := initialStageFixture(t)
	controller := "22222222-2222-4222-8222-222222222222"
	stage, err := initialStageExpected(base, p, controller, files)
	if err != nil || len(stage) != 17 {
		t.Fatal(err, len(stage))
	}
	for _, name := range p.Providers {
		cfg := stage["provider-"+name+".json"]
		if !bytes.Contains(cfg, []byte(`"create_origin":"stock-native-original-v1"`)) || !bytes.Contains(cfg, []byte(controller)) {
			t.Fatal("native configuration not bound")
		}
	}
	if validateProviderTOML(stage["garm.toml"], p.Providers) != nil {
		t.Fatal("wrong rendered provider names")
	}
	p.RoleLeafPins["provider-a-stock"] = strings.Repeat("f", 64)
	if _, err := initialStageExpected(base, p, controller, files); err == nil {
		t.Fatal("wrong independent leaf accepted")
	}
	p, base, files = initialStageFixture(t)
	files["provider-provider-a-stock-ca.pem"] = append(files["provider-provider-a-stock-ca.pem"], []byte("invalid")...)
	if _, err := initialStageExpected(base, p, controller, files); err == nil {
		t.Fatal("malformed CA accepted")
	}
	p, base, files = initialStageFixture(t)
	files["provider-provider-a-stock-ca.pem"] = base["api-cert.pem"]
	if _, err := initialStageExpected(base, p, controller, files); err == nil {
		t.Fatal("wrong valid CA accepted")
	}
	p, base, files = initialStageFixture(t)
	p.Providers = []string{"provider-b", "provider-a"}
	if _, err := initialStageExpected(base, p, controller, files); err == nil {
		t.Fatal("unreviewed ordering accepted")
	}
}
func TestInitialLoadedProviderListRequiresExactlyBothNativeNames(t *testing.T) {
	names := []string{"a", "b"}
	if initialProviderListMatches([]byte(`[{"name":"b","type":"external"},{"name":"a","type":"external"}]`), names) != nil {
		t.Fatal("valid provider list refused")
	}
	for _, raw := range []string{`null`, `[]`, `[{"name":"a","type":"external"}]`, `[{"name":"a","type":"external"},{"name":"a","type":"external"}]`, `[{"name":"a","type":"external"},{"name":"b","type":"incus"}]`, `[{"Name":"a","type":"external"},{"name":"b","type":"external"}]`, `[{"name":"z","name":"a","type":"external"},{"name":"b","type":"external"}]`} {
		if initialProviderListMatches([]byte(raw), names) == nil {
			t.Fatal("invalid provider list accepted", raw)
		}
	}
}
func TestInitialStageAtomicExchangeKeepsRetiredBase(t *testing.T) {
	parent := t.TempDir()
	live := filepath.Join(parent, "garm-config")
	stage := filepath.Join(parent, initialStageName)
	if os.Mkdir(live, 0700) != nil || os.Mkdir(stage, 0700) != nil {
		t.Fatal("fixture unavailable")
	}
	if os.WriteFile(filepath.Join(live, "marker"), []byte("base"), 0600) != nil || os.WriteFile(filepath.Join(stage, "marker"), []byte("new"), 0600) != nil {
		t.Fatal("fixture unavailable")
	}
	if initialSwapStage(parent) != nil {
		t.Skip("filesystem does not support atomic rename exchange")
	}
	a, err := os.ReadFile(filepath.Join(live, "marker"))
	if err != nil || string(a) != "new" {
		t.Fatal("new not mounted", err)
	}
	b, err := os.ReadFile(filepath.Join(stage, "marker"))
	if err != nil || string(b) != "base" {
		t.Fatal("base discarded", err)
	}
}
func TestInitialRunningAtStopsEveryPeerBeforeConfigExchange(t *testing.T) {
	for _, i := range []int{3, 4} {
		state, err := initialRunningAt(i)
		if err != nil || state != [3]bool{false, false, false} {
			t.Fatal("config exchange while running", state, err)
		}
	}
	if _, err := initialRunningAt(8); err == nil {
		t.Fatal("unexpected transition state")
	}
}

func TestInitialInternalNetworkRefusesBroadOrSharedRoute(t *testing.T) {
	id := strings.Repeat("a", 64)
	stock := strings.Repeat("b", 64)
	valid := initialNetworkResponse{ID: id, Name: "disposable-internal", Driver: "bridge", Scope: "local", Internal: true, Labels: map[string]string{"capacity.disposable-stock-egress": "true"}, Containers: map[string]json.RawMessage{stock: []byte(`{}`)}}
	valid.IPAM.Config = []struct{ Subnet, Gateway string }{{Subnet: "172.22.0.0/24", Gateway: "172.22.0.1"}}
	if initialValidateNetwork(valid, id, stock, valid.Name, true) != nil {
		t.Fatal("internal network refused")
	}
	unlabelled := valid
	unlabelled.Labels = nil
	if initialValidateNetwork(unlabelled, id, stock, valid.Name, true) == nil {
		t.Fatal("unapproved network allowed")
	}
	broad := valid
	broad.Internal = false
	if initialValidateNetwork(broad, id, stock, valid.Name, true) == nil {
		t.Fatal("broad bridge allowed")
	}
	shared := valid
	shared.Containers = map[string]json.RawMessage{stock: []byte(`{}`), strings.Repeat("c", 64): []byte(`{}`)}
	if initialValidateNetwork(shared, id, stock, valid.Name, true) == nil {
		t.Fatal("shared network allowed")
	}
	ipv6 := valid
	ipv6.EnableIPv6 = true
	if initialValidateNetwork(ipv6, id, stock, valid.Name, true) == nil {
		t.Fatal("unreviewed IPv6 allowed")
	}
}
func TestInitialRuntimeTrackingRejectsUnexpectedOldAndFreshGeneration(t *testing.T) {
	r := initialRuntimeTracking{Original: initialStockZeroObservation{ContainerPIDs: [3]int{2, 3, 4}, ContainerStarts: [3]uint64{1, 2, 3}}}
	if r.check(0, 0, 2, 1) != nil || r.check(0, 1, 7, 1) == nil {
		t.Fatal("old process generation tracking failed")
	}
	if r.check(0, 5, 2, 1) == nil || r.check(0, 5, 21, 15) != nil || r.check(0, 6, 22, 15) == nil {
		t.Fatal("fresh process generation tracking failed")
	}
}

func TestInitialProviderCompletionRequiresEveryBoundEffectAndFreshGeneration(t *testing.T) {
	r, files := initialProviderFixture(t)
	r.Stock.ContainerPIDs = [3]int{123, 124, 125}
	r.Stock.ContainerStarts = [3]uint64{2, 3, 4}
	r.Stage = &initialProviderStageBinding{Names: []string{"a", "b"}, BaseDigest: strings.Repeat("a", 64)}
	check := func(context.Context, initialProviderOperation) error { return nil }
	if executeInitialProviderFileProtocol(context.Background(), files, r, check, check, persistInitialProviderBoundFiles) != nil {
		t.Fatal("fixture effects failed")
	}
	after := r.Stock
	after.PID = 223
	after.ProcessStart = 12
	after.ContainerPIDs = [3]int{223, 224, 225}
	after.ContainerStarts = [3]uint64{12, 13, 14}
	receipt := initialProviderTransitionReceipt{Stock: after, Stage: *r.Stage}
	if files.create("initial-provider-transition-complete.json", receipt) != nil {
		t.Fatal("fixture completion failed")
	}
	if _, err := readInitialProviderTransitionEvidence(files, r.Spec); err != nil {
		t.Fatal("complete fixture refused", err)
	}
	if files.root.Remove("initial-provider-transition-3-confirmed.json") != nil {
		t.Fatal("fixture deletion failed")
	}
	if _, err := readInitialProviderTransitionEvidence(files, r.Spec); err == nil {
		t.Fatal("incomplete effects accepted")
	}
}
