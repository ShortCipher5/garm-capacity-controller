//go:build linux

package managedgarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestPostTerminalUpstreamPinExactFreshTLSIdentity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := func(c string) string { return strings.Repeat(c, 64) }
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "127.0.0.1"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(48 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, &ca, &ca, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	_, o, _ := successorFixture(t)
	o.PostTerminalRenewalSHA256 = h("a")
	o.EffectivePausedWriterSHA256 = h("b")
	o.EffectivePausedWriterBinding = "effective"
	o.GatewaySuccessorRestartFromSHA256 = h("c")
	o.GatewaySuccessorSHA256 = h("d")
	o.Generation.PassthroughGeneration = h("e")
	o.RestartFirstStartedAt = now.Add(-2 * time.Minute).Format(time.RFC3339Nano)
	o.RestartLastStartedAt = now.Add(-time.Minute).Format(time.RFC3339Nano)
	pin := admission.PostTerminalTrustPin{Role: "upstream-stock-ingress", Endpoint: "127.0.0.1:18443", Previous: h("1"), Installed: hashBytes(der), KeySHA256: hashBytes(cert.RawSubjectPublicKeyInfo), PreviousConfigSHA256: h("2"), InstalledConfigSHA256: h("3"), IngressExecutableSHA256: h("4"), ValidUntil: cert.NotAfter, IngressExpiresAt: now.Add(2 * time.Hour)}
	pin.InstalledConfigCertificatePath = "/root/new-leaf.pem"
	cfg := postTerminalIngressConfig{Controller: o.Generation.ControllerUUID, PublicListen: "192.0.2.1:443", PrivateListen: "127.0.0.1:8443", Upstream: pin.Endpoint, StockCertificate: pin.InstalledConfigCertificatePath, StockFingerprint: pin.Installed, ExpiresAt: pin.IngressExpiresAt.Format(time.RFC3339Nano)}
	initial, _ := json.Marshal(cfg)
	pin.InstalledConfigSHA256 = hashBytes(initial)
	e := postTerminalUpstreamEvidence{Version: "managed-post-terminal-upstream-trust/v1", NativeRenewalSHA256: o.PostTerminalRenewalSHA256, GatewaySuccessorSHA256: o.GatewaySuccessorSHA256, Endpoint: pin.Endpoint, Generation: o.Generation, PreviousConfigSHA256: pin.PreviousConfigSHA256, InstalledConfigSHA256: pin.InstalledConfigSHA256, PreviousLeafSHA256: pin.Previous, CurrentLeafSHA256: pin.Installed, KeySHA256: pin.KeySHA256, PreviousConfigPath: "/root/old.json", InitialConfigPath: "/root/initial.json", InstalledConfigPath: "/root/current.json", InitialConfig: initial, ActiveConfig: initial, LeaseExpiresAt: pin.IngressExpiresAt, EnrolledObservationSHA256: stockRenewalDigest(o), PublicListenerIdentity: "100:1000:1:2:3:" + pin.IngressExecutableSHA256, PrivateListenerIdentity: "100:1000:1:2:4:" + pin.IngressExecutableSHA256, LeafDER: der, IngressPID: 100, IngressStart: 1000, IngressExecutableSHA256: pin.IngressExecutableSHA256, ObservedAt: now.Add(-time.Second)}
	applied := now.Add(-3 * time.Minute)
	if !validPostTerminalUpstreamPin(e, o, pin, o.PostTerminalRenewalSHA256, applied, now) {
		t.Fatal("exact independently observed pin fixture refused")
	}
	for _, mutate := range []func(*postTerminalUpstreamEvidence){
		func(v *postTerminalUpstreamEvidence) { v.Endpoint = "127.0.0.2:18443" },
		func(v *postTerminalUpstreamEvidence) { v.ObservedAt = now.Add(-90 * time.Second) },
		func(v *postTerminalUpstreamEvidence) { v.ObservedAt = now.Add(time.Second) },
		func(v *postTerminalUpstreamEvidence) { v.NativeRenewalSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.GatewaySuccessorSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.Generation.PassthroughGeneration = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.PreviousConfigSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.InstalledConfigSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.PreviousLeafSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.CurrentLeafSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.KeySHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.IngressExecutableSHA256 = h("f") },
		func(v *postTerminalUpstreamEvidence) { v.IngressStart = 0 },
		func(v *postTerminalUpstreamEvidence) { v.InstalledConfigPath = v.PreviousConfigPath },
		func(v *postTerminalUpstreamEvidence) { v.LeafDER = []byte("forged") },
	} {
		v := e
		mutate(&v)
		if validPostTerminalUpstreamPin(v, o, pin, o.PostTerminalRenewalSHA256, applied, now) {
			t.Fatal("changed or stale evidence accepted")
		}
	}
	// A new actual lease advances exactly expiry, not trust or routing.
	cfg.ExpiresAt = now.Add(4 * time.Hour).Format(time.RFC3339Nano)
	newRaw, _ := json.Marshal(cfg)
	next := e
	next.ActiveConfig = newRaw
	next.InstalledConfigSHA256 = hashBytes(newRaw)
	next.LeaseExpiresAt = now.Add(4 * time.Hour)
	if !validPostTerminalUpstreamPin(next, o, pin, o.PostTerminalRenewalSHA256, applied, now) {
		t.Fatal("safe expiry advance refused")
	}
	cfg.Upstream = "127.0.0.2:18443"
	newRaw, _ = json.Marshal(cfg)
	next.ActiveConfig = newRaw
	next.InstalledConfigSHA256 = hashBytes(newRaw)
	if validPostTerminalUpstreamPin(next, o, pin, o.PostTerminalRenewalSHA256, applied, now) {
		t.Fatal("lease changed route")
	}
	old := pilotApproval{UpstreamLeaseConfigSHA256: e.InstalledConfigSHA256, UpstreamLeaseExpiresAt: e.LeaseExpiresAt.Format(time.RFC3339Nano)}
	fresh := pilotApproval{UpstreamLeaseConfigSHA256: hashBytes([]byte("advanced")), UpstreamLeaseExpiresAt: now.Add(4 * time.Hour).Format(time.RFC3339Nano)}
	if !monotonePostTerminalLease(old, fresh) || monotonePostTerminalLease(fresh, old) {
		t.Fatal("lease anti-replay failed")
	}
	same := old
	same.UpstreamLeaseConfigSHA256 = h("f")
	if monotonePostTerminalLease(old, same) {
		t.Fatal("same lease expiry changed hash")
	}
	pin.IngressExpiresAt = now
	if validPostTerminalUpstreamPin(e, o, pin, o.PostTerminalRenewalSHA256, applied, now) {
		t.Fatal("expired physical relay accepted")
	}
}
