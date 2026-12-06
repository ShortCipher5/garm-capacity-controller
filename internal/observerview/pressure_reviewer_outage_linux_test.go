//go:build linux

package observerview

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
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

type pressureOutageSampler func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error)

func (f pressureOutageSampler) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	return f(ctx)
}

type pressureOutageStock struct{}

func (pressureOutageStock) Observe(context.Context) (garmapi.DemandObservation, error) {
	return garmapi.DemandObservation{}, nil
}

// Disposable synthetic reviewers exercise the real pinned clients and dual
// signature verifier. They do not establish independent real host evidence.
func pressureOutageEndpoints(t *testing.T, opt enrolledmonitoring.OptIn, keys [2]ed25519.PrivateKey, calls *[2]atomic.Int32, available *atomic.Bool) [2]enrolledmonitoring.PressureReviewerTransport {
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
			calls[i].Add(1)
			if i == 1 && !available.Load() {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			msg, err := enrolledmonitoring.PressureAttestationMessage(role, c, c.Issued)
			if err != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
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

// Drive the existing private cadence checkpoint instead of sleeping through
// two nominal 30-second periods. Transport and wire verification are real.
func TestReviewedPressureHidesValueAcrossPinnedReviewerOutageAndRecovery(t *testing.T) {
	const token = "00000000000000000000000000000000000000000000000000000000000000aa"
	opt := enrolledOptions()
	opt.Observer.Role = enrolledmonitoring.PressureObserverRole
	opt.Observer.Mode = enrolledmonitoring.PressureObserverMode
	var signingKeys [2]ed25519.PrivateKey
	var publicKeys [2]ed25519.PublicKey
	for i := range signingKeys {
		var err error
		publicKeys[i], signingKeys[i], err = ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	review, err := enrolledmonitoring.NewPressureProjection(opt, publicKeys[0], publicKeys[1])
	if err != nil {
		t.Fatal(err)
	}
	var reviewerCalls [2]atomic.Int32
	var available atomic.Bool
	available.Store(true)
	endpoints := pressureOutageEndpoints(t, opt, signingKeys, &reviewerCalls, &available)
	enrollment, observer, err := enrolledmonitoring.NewPressureReviewerReaders(review, endpoints[0], endpoints[1])
	if err != nil {
		t.Fatal(err)
	}
	var samples int
	source, err := NewEnrolledPressureProjection(opt, review, pressureOutageSampler(func(context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
		samples++
		value := uint64(40 + samples)
		return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: opt.Observer, ObservedAt: time.Now(),
			Value: hosthealth.HostPressureWireV1{BootID: opt.Observer.BootID, MemoryAvailableBytes: &value}}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	host := opt.Enrollment.HostID
	dashboard, err := NewPressureDashboard([]string{host}, map[string]*EnrolledPressureProjection{host: source})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := New(token, pressureOutageStock{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	handler.SetPressureDashboard(dashboard)
	read := func() HostPressureRow {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, Path, nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		var response struct {
			Rows []HostPressureRow `json:"host_pressure"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &response) != nil ||
			len(response.Rows) != 1 || response.Rows[0].Host != host {
			t.Fatalf("unexpected observer response: %d %s", w.Code, w.Body)
		}
		return response.Rows[0]
	}
	poller, err := NewPressurePoller(source)
	if err != nil {
		t.Fatal(err)
	}
	var original time.Time
	var cycles int
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	poller.runCycle(ctx, func(context.Context) bool {
		cycles++
		row := read()
		if reviewerCalls[0].Load() != int32(cycles) || reviewerCalls[1].Load() != int32(cycles) {
			t.Fatalf("unexpected real mTLS reviewer counts in cycle %d", cycles)
		}
		switch cycles {
		case 1:
			if samples != 1 || row.Stage != PressureCurrent || row.Status != "current" ||
				row.Readings["memoryAvailableBytes"] != 41 || row.LastObservedAt == nil || row.SampleExpiresAt == nil {
				t.Fatalf("baseline capture not published: %+v", row)
			}
			original = *row.LastObservedAt
			available.Store(false)
		case 2:
			if samples != 1 || row.Stage != PressureReviewUnavailable || row.Status != "unavailable" ||
				len(row.Readings) != 0 || row.LastObservedAt != nil || row.SampleExpiresAt != nil || row.SampleRemainingMS != 0 {
				t.Fatalf("reviewer outage retained data or started another capture: %+v", row)
			}
			available.Store(true)
		case 3:
			if samples != 2 || row.Stage != PressureCurrent || row.Status != "current" ||
				row.Readings["memoryAvailableBytes"] != 42 || row.LastObservedAt == nil ||
				!row.LastObservedAt.After(original) || row.SampleExpiresAt == nil || !row.SampleExpiresAt.After(*row.LastObservedAt) {
				t.Fatalf("recovery did not publish a newly observed value: %+v", row)
			}
			return false
		}
		return true
	}, func(ctx context.Context) error {
		return review.RefreshPressureReview(ctx, enrollment, observer)
	})
	if cycles != 3 {
		t.Fatalf("outage/recovery test ended after %d cycles", cycles)
	}
}
