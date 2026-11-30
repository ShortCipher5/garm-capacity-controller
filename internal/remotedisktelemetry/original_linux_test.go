package remotedisktelemetry

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
)

func testBirth() diskallocation.Receipt {
	const a = "11111111-1111-4111-8111-111111111111"
	const b = "22222222-2222-4222-8222-222222222222"
	return diskallocation.Receipt{Controller: a, Pool: b, Host: "host-a", Reservation: strings.Repeat("1", 64), Operation: a, StockInstance: b, Project: "default", Instance: "runner", UUID: a, Generation: b, Created: time.Unix(123456789, 0).UTC(), Server: "incus", Version: "6.0.4", ServerSPKI: strings.Repeat("c", 64)}
}
func TestOriginalReaderPinsPeerHostReservationAndFreshChallenge(t *testing.T) {
	v := testBirth()
	var mode atomic.Int32
	var first atomic.Pointer[string]
	srv, trust, _, _ := testHTTPRoute(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.RequestURI() != diskallocation.Path || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
			t.Error("wrong request")
		}
		n := r.Header.Get("X-Disk-Proof-Nonce")
		if !diskallocation.Hash(n) {
			t.Error("missing challenge")
		}
		if p := first.Load(); p == nil {
			first.Store(&n)
		} else if n == *p {
			t.Error("challenge reused")
		}
		current := v
		switch mode.Load() {
		case 1:
			n = *first.Load()
		case 2:
			current.Host = "other"
		case 3:
			current.Version = "7.0.2"
		case 4:
			current.Reservation = strings.Repeat("f", 64)
		}
		w.Header().Set("X-Disk-Proof-Nonce", n)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(current)
	}))
	h := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
	r, ok := newOriginalReader(srv.URL, hex.EncodeToString(h[:]), v.Host, v.Reservation, trust.TLS)
	if !ok {
		t.Fatal("valid client refused")
	}
	ctx, cancel := context.WithTimeout(t.Context(), time.Second*3)
	defer cancel()
	if got, ok := r.read(ctx); !ok || got != v {
		t.Fatalf("verified projection refused: %+v", got)
	}
	for _, m := range []int32{1, 2, 3, 4} {
		mode.Store(m)
		if got, ok := r.read(ctx); ok || got != (diskallocation.Receipt{}) {
			t.Fatal("bad receipt admitted", m)
		}
	}
}
func TestDiskBirthRequiresSameDaemonAndBothIncarnationRecords(t *testing.T) {
	v := testBirth()
	s, _, _, _ := testHTTPRoute(t, http.NotFoundHandler())
	c := s.Certificate()
	pk := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	fp := sha256.Sum256(c.Raw)
	v.ServerSPKI = hex.EncodeToString(pk[:])
	env := map[string]any{"certificate": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), "certificate_fingerprint": hex.EncodeToString(fp[:]), "server_name": v.Server, "server_version": v.Version, "server_clustered": false}
	root := func() []byte {
		x, _ := json.Marshal(map[string]any{"api_version": "1.0", "auth": "trusted", "environment": env})
		return x
	}
	if !qualifiedLocalRoot(root(), &v) {
		t.Fatal("valid local root refused")
	}
	for _, k := range []string{"certificate_fingerprint", "server_name", "server_version", "certificate"} {
		old := env[k]
		env[k] = "wrong"
		if qualifiedLocalRoot(root(), &v) {
			t.Fatal(k)
		}
		env[k] = old
	}
	inst := map[string]any{"name": v.Instance, "project": v.Project, "created_at": v.Created, "status_code": 103}
	for _, k := range []string{"config", "expanded_config"} {
		inst[k] = map[string]string{"volatile.uuid": v.UUID, "volatile.uuid.generation": v.Generation, "user.garm-capacity.reservation": v.Reservation}
	}
	body := func() []byte { x, _ := json.Marshal(inst); return x }
	if !localOriginalInstance(body(), v) {
		t.Fatal("valid instance refused")
	}
	for _, k := range []string{"config", "expanded_config"} {
		for _, field := range []string{"volatile.uuid", "volatile.uuid.generation", "user.garm-capacity.reservation"} {
			m := inst[k].(map[string]string)
			prev := m[field]
			m[field] = "same-name-replacement"
			if localOriginalInstance(body(), v) {
				t.Fatal("replacement admitted", k, field)
			}
			m[field] = prev
		}
	}
	inst["status_code"] = 102
	if localOriginalInstance(body(), v) {
		t.Fatal("stopped guest admitted")
	}
	inst["status_code"] = 103
	inst["created_at"] = v.Created.Add(time.Second)
	if localOriginalInstance(body(), v) {
		t.Fatal("different birth admitted")
	}
}

func TestOriginalReaderDoesNotSendHTTPWithoutMutualTLS(t *testing.T) {
	v := testBirth()
	var calls atomic.Int32
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		// This looks like the expected proof at the HTTP boundary, but the
		// server-auth-only listener never challenges for the dedicated leaf.
		w.Header().Set("X-Disk-Proof-Nonce", r.Header.Get("X-Disk-Proof-Nonce"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	})
	legit, trust, _, _ := testHTTPRoute(t, h)
	for _, setting := range []struct {
		name string
		mode tls.ClientAuthType
	}{
		{"server-auth-only", tls.NoClientCert},
		{"required-verified-client", tls.RequireAndVerifyClientCert},
	} {
		t.Run(setting.name, func(t *testing.T) {
			before := calls.Load()
			srv := httptest.NewUnstartedServer(h)
			srv.TLS = legit.TLS.Clone()
			srv.TLS.ClientAuth = setting.mode
			srv.StartTLS()
			defer srv.Close()
			pin := sha256.Sum256(srv.Certificate().RawSubjectPublicKeyInfo)
			reader, ok := newOriginalReader(srv.URL, hex.EncodeToString(pin[:]), v.Host, v.Reservation, trust.TLS)
			if !ok {
				t.Fatal("valid startup peer refused")
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second*3)
			defer cancel()
			got, ok := reader.read(ctx)
			if setting.mode == tls.NoClientCert {
				if ok || got != (diskallocation.Receipt{}) || calls.Load() != before {
					t.Fatal("server without client-certificate challenge received HTTP or returned proof")
				}
			} else if !ok || got != v || calls.Load() != before+1 {
				t.Fatal("enrolled mTLS server did not answer the exact proof read")
			}
		})
	}
}

func TestOriginalReviewRejectsCredentialKeyReuseAcrossEveryRole(t *testing.T) {
	roles := [5][32]byte{{1}, {2}, {3}, {4}, {5}}
	check := func(keys [5][32]byte) bool {
		r := originalReader{serverKey: keys[0], clientKey: keys[1]}
		review := localReview{serverKey: keys[3], clientKey: keys[4]}
		review.scope.HostFingerprint = hex.EncodeToString(keys[2][:])
		return r.distinctFromReview(review)
	}
	if !check(roles) {
		t.Fatal("distinct roles refused")
	}
	for i := range roles {
		missing := roles
		missing[i] = [32]byte{}
		if check(missing) {
			t.Fatalf("accepted missing role %d", i)
		}
		for j := i + 1; j < len(roles); j++ {
			duplicate := roles
			duplicate[i] = duplicate[j]
			if check(duplicate) {
				t.Fatalf("accepted key reuse across roles %d and %d", i, j)
			}
		}
	}
}
