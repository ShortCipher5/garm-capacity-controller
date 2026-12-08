package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"golang.org/x/crypto/ssh"
	"net/url"
	"os"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
)

func TestAuthenticatedSSHLeafBecomesDurableTrustOnlyForExactReviewedInstall(t *testing.T) {
	f := testsupport.Identity(t, "fresh-daemon")
	cfgBytes, e := os.ReadFile(f.Configuration)
	if e != nil {
		t.Fatal(e)
	}
	var cfg struct {
		Endpoint string
		TLS      securefiles.TLSFiles
	}
	if e = json.Unmarshal(cfgBytes, &cfg); e != nil {
		t.Fatal(e)
	}
	// Test fixture only: obtain the public leaf independently, using its test CA
	// to model the public certificate a pinned SSH installation returned.
	trust, e := securefiles.LoadTLS(cfg.TLS)
	if e != nil {
		t.Fatal(e)
	}
	u, _ := url.Parse(cfg.Endpoint)
	c, e := tls.Dial("tcp", u.Host, trust)
	if e != nil {
		t.Fatal(e)
	}
	leaf := c.ConnectionState().PeerCertificates[0].Raw
	c.Close()
	cfg.TLS.CA = "" // production lookup has no pre-existing daemon CA or static SPKI
	store := managementStore(t)
	ctx := context.Background()
	if e = store.InitializeIncusSetup(ctx); e != nil {
		t.Fatal(e)
	}
	s := &setupAnchorSource{id: "setup-a", binding: strings.Repeat("b", 64), profile: onboardingProfileConfiguration{Endpoint: cfg.Endpoint, Project: "runners", TLS: cfg.TLS}, store: store}
	digest := strings.Repeat("c", 64)
	if _, e = s.PhysicalIdentity(ctx); e == nil {
		t.Fatal("unregistered remote was trusted")
	}
	report := incussetup.Report{State: "configured", Outcome: "verified", Version: "6.0.4", Certificate: fmt.Sprintf("%x", sha256.Sum256(leaf)), DaemonLeaf: leaf}
	if e = s.enroll(ctx, digest, report); e == nil {
		t.Fatal("unsolicited certificate stored before journal intent")
	}
	if e = store.BeginIncusSetup(ctx, s.id, digest); e != nil {
		t.Fatal(e)
	}
	for _, edit := range []func(*incussetup.Report){func(r *incussetup.Report) { r.Certificate = strings.Repeat("0", 64) }, func(r *incussetup.Report) { r.Version = "9.9" }, func(r *incussetup.Report) { r.DaemonLeaf = nil }, func(r *incussetup.Report) { r.Outcome = "preserved" }} {
		bad := report
		edit(&bad)
		if e = s.enroll(ctx, digest, bad); e == nil {
			t.Fatal("unverified/mismatched report accepted")
		}
	}
	a, e := store.LatestIncusSetup(ctx, s.id)
	if e != nil || a.Status != "unknown" {
		t.Fatal(a, e)
	}
	// The last case withdraws after the transaction has staged both writes
	// and its audit. The whole transaction must roll back.
	for validThrough := 0; validThrough <= 3; validThrough++ {
		checks := 0
		if e := s.enrollGuarded(ctx, digest, report, func(context.Context) bool {
			checks++
			return checks <= validThrough
		}); e == nil || checks != validThrough+1 {
			t.Fatalf("guarded enrollment ignored withdrawal at %d: checks=%d, err=%v", validThrough+1, checks, e)
		}
		a, e := store.LatestIncusSetup(ctx, s.id)
		if e != nil || a.Status != "unknown" {
			t.Fatalf("withdrawal committed the staged status: %+v %v", a, e)
		}
		if _, e := store.IncusSetupAnchor(ctx, s.id, s.binding); e == nil {
			t.Fatal("withdrawal left a connector anchor behind")
		}
	}
	if e = s.enroll(ctx, digest, report); e != nil {
		t.Fatal(e)
	}
	readback, e := s.PhysicalIdentity(ctx)
	if e != nil || readback.CertificateFingerprint() != report.Certificate {
		t.Fatal("durable authenticated readback", e)
	}
	a, e = store.LatestIncusSetup(ctx, s.id)
	if e != nil || a.Status != "verified" {
		t.Fatal(a, e)
	}
	if _, e = store.IncusSetupAnchor(ctx, s.id, strings.Repeat("a", 64)); e == nil {
		t.Fatal("changed deployment binding reused trust")
	}
	digest2 := strings.Repeat("e", 64)
	if e = store.BeginIncusSetup(ctx, s.id, digest2); e != nil {
		t.Fatal(e)
	}
	if e = s.enroll(ctx, digest2, report); e == nil {
		t.Fatal("previous identity re-enrolled")
	}
	a, e = store.LatestIncusSetup(ctx, s.id)
	if e != nil || a.Status != "unknown" {
		t.Fatal("failed insert did not roll back status", a, e)
	}
	public, _ := json.Marshal(report)
	if bytes.Contains(public, []byte("DaemonLeaf")) || bytes.Contains(public, []byte("enrolled_public_der")) {
		t.Fatal("wire-only public key returned via operator API")
	}
}

func TestBootstrapProfileAcceptsOnlyItsOwnReviewedSetupTarget(t *testing.T) {
	f := testsupport.Identity(t, "setup-config")
	raw, e := os.ReadFile(f.Configuration)
	if e != nil {
		t.Fatal(e)
	}
	var files struct{ TLS securefiles.TLSFiles }
	if e = json.Unmarshal(raw, &files); e != nil {
		t.Fatal(e)
	}
	files.TLS.CA = ""
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	h, _ := ssh.NewSignerFromKey(key)
	tgt := incussetup.Target{Address: "10.40.0.7", Port: 22, HostKey: string(ssh.MarshalAuthorizedKey(h.PublicKey())), User: "bootstrap", AdminFingerprint: ssh.FingerprintSHA256(h.PublicKey())}
	entry := incusSetupEntry{Target: tgt, Profile: "profile-a", Bootstrap: &incusSetupBootstrap{Project: "runners", Listen: "10.40.0.7:8443", ClientCertificateFile: files.TLS.Certificate}}
	p := onboardingProfileConfiguration{TrustFromSetup: "server-a", Endpoint: "https://10.40.0.7:8443", Project: "runners", VerifiedServerName: "fresh.example.test", TLS: files.TLS}
	a := &adminConfiguration{EnableIncusSetup: true, IncusSetup: &incusSetupConfiguration{Targets: map[string]incusSetupEntry{"server-a": entry}}}
	src, e := setupProfileAnchor(a, entry.Profile, p, nil)
	if e != nil {
		t.Fatal(e)
	}
	if _, _, e := src.Open(context.Background()); e == nil {
		t.Fatal("setup check activated a transport before enrollment")
	}
	for _, edit := range []func(*onboardingProfileConfiguration){
		func(v *onboardingProfileConfiguration) { v.TrustFromSetup = "another" },
		func(v *onboardingProfileConfiguration) { v.Project = "default" },
		func(v *onboardingProfileConfiguration) { v.VerifiedServerName = "*.example.test" },
		func(v *onboardingProfileConfiguration) { v.Endpoint = "https://different.example:8443" },
		func(v *onboardingProfileConfiguration) { v.TLS.CA = "unsolicited" },
		func(v *onboardingProfileConfiguration) { v.ServerKeySHA256 = strings.Repeat("0", 64) },
	} {
		bad := p
		edit(&bad)
		if _, e := setupProfileAnchor(a, entry.Profile, bad, nil); e == nil {
			t.Fatal("unbound profile accepted")
		}
	}
	p.VerifiedServerName = "new.example.test"
	src2, e := setupProfileAnchor(a, entry.Profile, p, nil)
	if e != nil || src.binding == src2.binding {
		t.Fatal("identity change did not invalidate anchor", e)
	}
}
