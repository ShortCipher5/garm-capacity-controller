//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

func TestObserverTimestampStartupUsesExactReceiptAndWithdrawsExistingRoute(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var sampleCalls atomic.Int32
	source, projection := pressureRuntimeTestSource(t, &sampleCalls)
	base, err := projection.Current(ctx, "pressure-test")
	if err != nil {
		t.Fatal(err)
	}
	run, err := newObserverPressureRuntime([]string{"pressure-test"}, map[string]*observerview.EnrolledPressureProjection{"pressure-test": source})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	key := func(index byte) ed25519.PrivateKey {
		return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{index}, ed25519.SeedSize))
	}
	cert := func(index byte, ca bool) ([]byte, string) {
		t.Helper()
		k := key(index)
		c := &x509.Certificate{SerialNumber: big.NewInt(int64(index)), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
			IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature}
		if ca {
			c.KeyUsage |= x509.KeyUsageCertSign
		}
		raw, err := x509.CreateCertificate(nil, c, c, k.Public(), k)
		if err != nil {
			t.Fatal(err)
		}
		p, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		h := sha256.Sum256(p.RawSubjectPublicKeyInfo)
		return raw, hex.EncodeToString(h[:])
	}
	serverDER, serverPin := cert(2, false)
	caDER, caPin := cert(3, true)
	server := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: key(2)}}}
	pin := func(label string) string { h := sha256.Sum256([]byte(label)); return hex.EncodeToString(h[:]) }
	trust := enrolledmonitoring.Tier2CommissioningTrust{PressureEnvelopeSHA256: pin("envelope"), RosterSHA256: pin("roster"),
		ObserverConfigSHA256: pin("observer"), SiteEpoch: 2, Publisher: key(1).Public().(ed25519.PublicKey)}
	a := enrolledmonitoring.Tier2CommissioningAuthorization{Version: 1, NotBeforeUnix: now.Unix() - 1, ExpiresUnix: now.Unix() + 120,
		Tier2CommissioningScope: enrolledmonitoring.Tier2CommissioningScope{
			PressureEnvelopeSHA256: trust.PressureEnvelopeSHA256, RosterSHA256: trust.RosterSHA256,
			ObserverConfigSHA256: trust.ObserverConfigSHA256, SiteEpoch: trust.SiteEpoch,
			SetupTargetID: "original", SetupTargetSHA256: pin("target"), SetupSSHHostSPKISHA256: pin("ssh"), InstanceID: "instance",
			HostProvisionSHA256: pin("host"), MachineIDSHA256: pin("machine"), ConnectedEnrollmentID: pin("enrollment"),
			ConnectorProfile: "stock", ConnectorProject: "stock", Enrollment: base.Enrollment, Observer: base.Observer,
			TimestampServerSPKISHA256: serverPin, TimestampClientSPKISHA256: pin("client"), TimestampClientCASPKISHA256: caPin,
		}}
	encode := func(v any) []byte {
		t.Helper()
		p, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	raw := encode(enrolledmonitoring.Tier2CommissioningEnvelope{Authorization: a, Signature: ed25519.Sign(key(1),
		append([]byte(enrolledmonitoring.Tier2CommissioningSignatureDomain), encode(a)...))})
	files := map[string][]byte{"config": encode(installedObserverTimestampConfig{1, "receipt", pin(string(raw)), "ca"}),
		"receipt": raw, "ca": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})}
	read := func(path string, max int64) ([]byte, error) { return files[path], nil }
	opt := enrolledmonitoring.OptIn{Enabled: true, Enrollment: base.Enrollment, Observer: base.Observer}
	clock := func() time.Time { return now }
	ownerLive := true
	owner := observerlease.With(ctx, func() bool { return ownerLive })
	live := func() bool { return true }
	prepare := func(tr enrolledmonitoring.Tier2CommissioningTrust, chosen *enrolledmonitoring.OptIn, reserved []string) *observerDashboardTimestampRoute {
		return prepareObserverHeldTimestampRoute(owner, "config", server, chosen, projection, run, reserved, tr, live, read, clock)
	}
	for _, wrong := range []string{a.TimestampClientSPKISHA256, a.TimestampClientCASPKISHA256} {
		if prepare(trust, &opt, []string{wrong}) != nil {
			t.Fatal("accepted reserved role collision")
		}
	}
	wrong := trust
	wrong.RosterSHA256 = pin("wrong")
	if prepare(wrong, &opt, nil) != nil {
		t.Fatal("accepted wrong active roster")
	}
	wrongOpt := opt
	wrongOpt.Enrollment.ConnectionRevision++
	if prepare(trust, &wrongOpt, nil) != nil {
		t.Fatal("accepted noncanonical enrollment")
	}
	route := prepare(trust, &opt, nil)
	if route == nil {
		t.Fatal("valid receipt could not prepare timestamp route")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		run.pollers[0].RunReviewed(ctx, func(scope context.Context) error {
			_, err := projection.Current(scope, base.Enrollment.HostID)
			return err
		})
	}()
	defer func() {
		cancel()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("poller did not stop")
		}
	}()
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-deadline.C:
			t.Fatal("fixture did not acquire held observation")
		case <-tick.C:
		}
		if run.pollers[0].View(ctx).Stage == observerview.PressureCurrent {
			break
		}
	}
	call := func(want int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, observerTier2TimestampPath, nil)
		r = r.WithContext(context.WithValue(r.Context(), observerTimestampTLSContextKey{}, a.TimestampClientSPKISHA256))
		w := httptest.NewRecorder()
		route.handler.ServeHTTP(w, r)
		if w.Code != want || (want == http.StatusOK && w.Body.Len() != 9) || (want != http.StatusOK && w.Body.Len() != 0) {
			t.Fatalf("expected %d, got %d and %d bytes", want, w.Code, w.Body.Len())
		}
	}
	call(http.StatusOK)
	oldConfig := files["config"]
	files["config"] = append(append([]byte(nil), oldConfig...), '\n')
	call(http.StatusServiceUnavailable)
	files["config"] = oldConfig
	oldCA := files["ca"]
	files["ca"] = append(append([]byte(nil), oldCA...), '\n')
	call(http.StatusServiceUnavailable)
	files["ca"] = oldCA
	delete(files, "receipt")
	call(http.StatusServiceUnavailable)
	if prepare(trust, &opt, nil) != nil {
		t.Fatal("prepared route without protected receipt")
	}
	files["receipt"] = raw
	ownerLive = false
	call(http.StatusServiceUnavailable)
	ownerLive = true
	now = time.Unix(a.ExpiresUnix, 0)
	call(http.StatusServiceUnavailable)
}

func TestObserverTimestampProtectedLoaderRefusesOrdinaryFiles(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "unprotected")
	if err := os.WriteFile(path, []byte("fixture"), 0444); err != nil {
		t.Fatal(err)
	}
	if _, err := readInstalledObserverTimestampFile(path, 1024); err == nil {
		t.Fatal("accepted a user-owned or non-read-only mounted input")
	}
}

func TestObserverTimestampWriterClientMustBeDistinctFromListenerAndOtherLocalRoles(t *testing.T) {
	dashboardPin, stockPin, independent := strings.Repeat("1", 64), strings.Repeat("2", 64), strings.Repeat("3", 64)
	snapshot := &observerDashboardTLSSnapshot{credentials: map[observerDashboardTLSSlot]observerDashboardTLSCredential{
		{role: observerTLSDashboard}: {identity: observerDashboardTLSIdentity{localPin: dashboardPin}},
		{role: observerTLSStock}:     {identity: observerDashboardTLSIdentity{localPin: stockPin}},
	}}
	if observerTimestampWriterClientDistinct(dashboardPin, snapshot) || observerTimestampWriterClientDistinct(stockPin, snapshot) ||
		observerTimestampWriterClientDistinct("", snapshot) || !observerTimestampWriterClientDistinct(independent, snapshot) {
		t.Fatal("unexpected writer client separation decision")
	}
	delete(snapshot.credentials, observerDashboardTLSSlot{role: observerTLSDashboard})
	if observerTimestampWriterClientDistinct(independent, snapshot) {
		t.Fatal("allowed without a known listener role")
	}
}
