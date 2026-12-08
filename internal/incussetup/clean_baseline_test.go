package incussetup

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testCleanBaseline() CleanBaseline {
	pin := func(v string) string { return strings.Repeat(v, 64) }
	now := time.Now()
	return CleanBaseline{ProfileSHA256: pin("a"), ImageSHA256: pin("b"), InspectionSHA256: pin("c"), RecipeSHA256: RecipeHash(),
		HostProvisionSHA256: pin("d"), MachineIDSHA256: pin("e"), BootID: "0832bd77-2000-4000-8000-cecf31bbab10",
		IncusPackageVersion: "6.0.4-2+deb13u11", DNSMasqPackageVersion: "2.91-1", IssuedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Hour)}
}

func TestCleanBaselineScopeAndNoLegacyFallback(t *testing.T) {
	pin := func(v string) string { return strings.Repeat(v, 64) }
	now := time.Now()
	b := testCleanBaseline()
	if !b.Valid(now) {
		t.Fatal("exact protected pin rejected")
	}
	host, admin := signer(t), signer(t)
	target := Target{Address: "192.0.2.1", Port: 22, User: "root", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
	no := false
	report := Report{State: "pristine", Outcome: "observed", Version: "6.0.4", Nonce: pin("1"), CleanBaselineReceipt: pin("2"), Eligible: &no}
	got := target.CleanReview(b, report)
	if got == "" {
		t.Fatal("exact receipt rejected")
	}
	if _, err := target.runWithClean(context.Background(), admin, &report, nil, nil); err == nil {
		t.Fatal("ordinary Run accepted protected clean receipt")
	}
	changed := b
	changed.HostProvisionSHA256 = pin("f")
	if target.CleanReview(changed, report) == got {
		t.Fatal("provision handoff not bound")
	}
	changed = b
	changed.ExpiresAt = now.Add(-time.Second)
	if target.CleanReview(changed, report) != "" {
		t.Fatal("expired baseline accepted")
	}
	for _, phase := range []string{"missing", "manual_review", "configured", "pristine_missing_dnsmasq"} {
		other := report
		other.State = phase
		if target.CleanReview(b, other) != "" {
			t.Fatalf("%s was not positive clean pristine", phase)
		}
		if _, err := target.runWithClean(context.Background(), admin, &other, &b, nil); err == nil {
			t.Fatal("invalid previous report may cross SSH")
		}
	}
	other := report
	other.CleanBaselineReceipt = ""
	if target.CleanReview(b, other) != "" {
		t.Fatal("ordinary pristine report accepted as protected receipt")
	}
	if exactBridgeInspectionIdentityKeys([]byte(`{"clean_baseline_receipt":"a","Clean_Baseline_Receipt":"b"}`)) {
		t.Fatal("alias can replace receipt")
	}
}

func TestCleanBaselineDebianVersions(t *testing.T) {
	for _, v := range []string{"1:2:7.0-1", "6.0:7.0-1", ":6.0-1", "6.0-1:", "6.0-", "v6.0-1", "6.0-1_"} {
		b := testCleanBaseline()
		b.IncusPackageVersion = v
		if b.Valid(time.Now()) {
			t.Fatalf("invalid Debian Incus version %q", v)
		}
	}
	b := testCleanBaseline()
	b.IncusPackageVersion = "1:7.0~rc2-alpha-1+deb13u1"
	b.DNSMasqPackageVersion = "2:2.91-1+deb13u2"
	if !b.Valid(time.Now()) {
		t.Fatal("valid epoch rejected")
	}
}

func TestCleanBaselineGuardBeforeDialAndAfterAuth(t *testing.T) {
	b := testCleanBaseline()
	host, admin := signer(t), signer(t)
	target := Target{Address: "192.0.2.1", Port: 22, User: "bootstrap", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := target.RunCleanGuarded(ctx, admin, b, nil, nil); err == nil {
		t.Fatal("nil guard accepted")
	}
	if _, err := target.runWithCleanGuard(ctx, admin, nil, &b, func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("revoked profile reached dial")
		return nil, Err
	}, func(context.Context) bool { return false }); err == nil {
		t.Fatal("revoked profile accepted")
	}
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if ssh.FingerprintSHA256(key) != target.AdminFingerprint {
			return nil, Err
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	authenticated := make(chan struct{})
	dispatched := make(chan bool, 1)
	go func() {
		found := false
		defer func() { dispatched <- found }()
		conn, e := local.Accept()
		if e != nil {
			return
		}
		defer conn.Close()
		server, channels, requests, e := ssh.NewServerConn(conn, cfg)
		if e != nil {
			return
		}
		defer server.Close()
		close(authenticated)
		go ssh.DiscardRequests(requests)
		for incoming := range channels {
			ch, reqs, e := incoming.Accept()
			if e != nil {
				return
			}
			defer ch.Close()
			for req := range reqs {
				found = true
				_ = req.Reply(false, nil)
			}
		}
	}()
	calls := 0
	_, err = target.runWithCleanGuard(ctx, admin, nil, &b, func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "tcp", local.Addr().String())
	}, func(context.Context) bool {
		calls++
		if calls == 1 {
			return true
		}
		select {
		case <-authenticated:
		case <-ctx.Done():
			t.Error("post-auth guard preceded pinned authentication")
		}
		return false
	})
	if err == nil || calls != 2 {
		t.Fatalf("expected second guard refusal, calls=%d err=%v", calls, err)
	}
	select {
	case found := <-dispatched:
		if found {
			t.Fatal("remote request dispatched after guard withdrawal")
		}
	case <-ctx.Done():
		t.Fatal("fixture did not drain")
	}
}
