//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerview"
)

type pressureCompositionSampler func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error)

func (f pressureCompositionSampler) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	return f(ctx)
}

type pressureCompositionStock struct{}

func (pressureCompositionStock) Observe(context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{}, nil
}

// Disposable synthetic reviewers exercise the real pinned clients and dual
// signature verifier. They do not establish independent real host evidence.
func pressureCompositionEndpoints(t *testing.T, opt enrolledmonitoring.OptIn, keys [2]ed25519.PrivateKey, calls *[2]atomic.Int32) [2]enrolledmonitoring.PressureReviewerTransport {
	t.Helper()
	makeKey := func() (ed25519.PublicKey, ed25519.PrivateKey) {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return pub, key
	}
	now := time.Now()
	pub, rootKey := makeKey()
	root := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, pub, rootKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	leaf := func(serial int64, use x509.ExtKeyUsage) (tls.Certificate, string) {
		t.Helper()
		pub, key := makeKey()
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), NotBefore: root.NotBefore, NotAfter: root.NotAfter,
			IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{use}}
		raw, err := x509.CreateCertificate(rand.Reader, tpl, ca, pub, rootKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		return tls.Certificate{Certificate: [][]byte{raw}, PrivateKey: key}, hex.EncodeToString(hash[:])
	}
	var out [2]enrolledmonitoring.PressureReviewerTransport
	for i, role := range []enrolledmonitoring.ReviewRole{enrolledmonitoring.EnrollmentReviewer, enrolledmonitoring.ObserverReviewer} {
		path := enrolledmonitoring.PressureEnrollmentReviewPath
		if i == 1 {
			path = enrolledmonitoring.PressureObserverReviewPath
		}
		server, serverPin := leaf(int64(2+i*2), x509.ExtKeyUsageServerAuth)
		client, clientPin := leaf(int64(3+i*2), x509.ExtKeyUsageClientAuth)
		h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, enrolledmonitoring.MaxPressureReviewRequestBytes+1))
			if err != nil || r.Method != http.MethodPost || r.URL.RequestURI() != path ||
				r.TLS == nil || len(r.TLS.PeerCertificates) != 1 || len(r.TLS.VerifiedChains) == 0 {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			peer := sha256.Sum256(r.TLS.PeerCertificates[0].RawSubjectPublicKeyInfo)
			c, err := enrolledmonitoring.DecodePressureReviewRequest(raw, role)
			if err != nil || hex.EncodeToString(peer[:]) != clientPin || c.Enrollment != opt.Enrollment || c.Observer != opt.Observer {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			msg, err := enrolledmonitoring.PressureAttestationMessage(role, c, c.Issued)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			calls[i].Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Connection", "close")
			_ = json.NewEncoder(w).Encode(map[string]string{"role": string(role), "nonce": hex.EncodeToString(c.Nonce[:]),
				"observed_at": c.Issued.UTC().Format(time.RFC3339Nano), "signature": base64.StdEncoding.EncodeToString(ed25519.Sign(keys[i], msg))})
		})
		srv := httptest.NewUnstartedServer(h)
		srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		out[i] = enrolledmonitoring.PressureReviewerTransport{Address: srv.Listener.Addr().String(), ServerName: "127.0.0.1",
			ServerSPKI: serverPin, ClientSPKI: clientPin, RootCertificatesDER: [][]byte{der}, ClientCertificate: client}
	}
	return out
}

func TestReviewedPressureRuntimePublishesOneProtectedCurrentReading(t *testing.T) {
	const host = "east"
	const token = "00000000000000000000000000000000000000000000000000000000000000aa"
	opt := observerPressureFixture(t, host, "192.0.2.10", 10).monitoring
	var keys [2]ed25519.PrivateKey
	var pubs [2]ed25519.PublicKey
	for i := range keys {
		var err error
		pubs[i], keys[i], err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	review, err := enrolledmonitoring.NewPressureProjection(opt, pubs[0], pubs[1])
	if err != nil {
		t.Fatal(err)
	}
	var reviewerCalls [2]atomic.Int32
	var samples atomic.Int32
	sampler := pressureCompositionSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		if reviewerCalls[0].Load() != 1 || reviewerCalls[1].Load() != 1 {
			t.Error("sample began without both exact reviewers")
		}
		samples.Add(1)
		memory := uint64(42)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: time.Now(),
			Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &memory}}, nil
	})
	source, err := observerview.NewEnrolledPressureProjection(opt, review, sampler)
	if err != nil {
		t.Fatal(err)
	}
	runtime, err := newObserverPressureRuntime([]string{host}, map[string]*observerview.EnrolledPressureProjection{host: source})
	if err != nil {
		t.Fatal(err)
	}
	cohort := &observerPressureSources{runtime: runtime, reviews: map[string]*enrolledmonitoring.Projection{host: review},
		reviewerReservedPins: map[string]bool{opt.Enrollment.DaemonSPKISHA256: true}}
	endpoints := pressureCompositionEndpoints(t, opt, keys, &reviewerCalls)
	bindings, err := prepareObserverPressureReviewBindings(cohort,
		[]observerPressureReviewerBinding{{host: host, enrollment: endpoints[0], observer: endpoints[1]}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addon, err := newReviewedObserverPressureAddon(cohort, bindings)
	if err != nil {
		t.Fatal(err)
	}
	view, err := observerview.New(token, pressureCompositionStock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	addon.attach(view)

	query := func(path string, authorize bool) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if authorize {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		view.ServeHTTP(w, r)
		return w
	}
	read := func() observerview.HostPressureRow {
		t.Helper()
		w := query(observerview.Path, true)
		var body struct {
			Rows []observerview.HostPressureRow `json:"host_pressure"`
		}
		if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "host_pressure_history") ||
			json.Unmarshal(w.Body.Bytes(), &body) != nil || len(body.Rows) != 1 || body.Rows[0].Host != host {
			t.Fatalf("unexpected protected current-only response: %d %s", w.Code, w.Body)
		}
		return body.Rows[0]
	}
	if w := query(observerview.Path, false); w.Code != http.StatusUnauthorized || w.Body.Len() != 0 {
		t.Fatal("unauthenticated request disclosed host pressure")
	}
	if w := query(observerview.Path+"/host-pressure-history?host="+host, true); w.Code != http.StatusNotFound {
		t.Fatal("current-only runtime exposed history")
	}
	if row := read(); row.Status != "unavailable" || samples.Load() != 0 ||
		reviewerCalls[0].Load() != 0 || reviewerCalls[1].Load() != 0 {
		t.Fatal("passive request triggered review or capture")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		addon.run(ctx)
		close(done)
	}()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	row := read()
	for row.Status != "current" {
		select {
		case <-ctx.Done():
			t.Fatalf("no protected current reading: reviews=%d/%d samples=%d", reviewerCalls[0].Load(), reviewerCalls[1].Load(), samples.Load())
		case <-ticker.C:
			row = read()
		}
	}
	if row.Readings["memoryAvailableBytes"] != 42 || row.LastObservedAt == nil || row.SampleExpiresAt == nil ||
		!row.SampleExpiresAt.After(*row.LastObservedAt) || row.SampleRemainingMS <= 0 {
		t.Fatalf("current pressure payload lost the verified memory value or receipt window: %+v", row)
	}
	if samples.Load() != 1 || reviewerCalls[0].Load() != 1 || reviewerCalls[1].Load() != 1 {
		t.Fatal("a current pressure reading did not represent exactly one reviewed capture")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("test supervisor did not stop")
	}
	if row := read(); row.Status != "unavailable" || len(row.Readings) != 0 {
		t.Fatal("canceled worker still published its held reading")
	}
}
