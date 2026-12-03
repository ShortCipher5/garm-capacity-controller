package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func signer(t *testing.T) ssh.Signer {
	t.Helper()
	_, p, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	k, e := ssh.NewSignerFromKey(p)
	if e != nil {
		t.Fatal(e)
	}
	return k
}
func TestIncusSetupBridgePrerequisiteReportIsNotMutable(t *testing.T) {
	no := false
	nonce := strings.Repeat("a", 64)
	report := Report{Nonce: nonce, Outcome: "observed", State: "pristine_missing_dnsmasq", Version: "6.0.4", Eligible: &no,
		Certificate: strings.Repeat("b", 64), NativeArchitecture: "amd64"}
	if !report.valid("inspect", nonce) || report.Mutable() {
		t.Fatal("missing bridge helper must be a valid observation but not an approved setup")
	}
	for _, bare := range []Report{
		{Nonce: nonce, Outcome: "observed", State: "pristine_missing_dnsmasq", Version: "6.0.4", Eligible: &no},
		{Nonce: nonce, Outcome: "observed", State: "pristine_missing_dnsmasq", Version: "6.0.4", Eligible: &no,
			Certificate: strings.Repeat("b", 64), NativeArchitecture: "all"},
		{Nonce: nonce, Outcome: "observed", State: "pristine_missing_dnsmasq", Version: "6.0.4", Eligible: &no,
			Certificate: "not-hex", NativeArchitecture: "amd64"},
	} {
		if bare.valid("inspect", nonce) {
			t.Fatal("bridge observation without the exact daemon identity and native architecture")
		}
	}
	report.Outcome = "changed"
	report.Certificate, report.NativeArchitecture = "", ""
	if !report.valid("apply", nonce) || report.Mutable() {
		t.Fatal("missing bridge helper after approval must report changed without making it mutable")
	}
	report.Outcome = "observed"
	if report.valid("inspect", nonce) {
		t.Fatal("inspection must bind the daemon identity and native architecture")
	}
	report.Outcome = "changed"
	report.Version = ""
	if report.valid("apply", nonce) {
		t.Fatal("installed-but-unconfigured state needs a daemon version")
	}
}

func TestIncusSetupBridgeAPTHintIsInspectionOnly(t *testing.T) {
	no := false
	nonce := strings.Repeat("a", 64)
	r := Report{Nonce: nonce, Outcome: "observed", State: "pristine_missing_dnsmasq", Version: "6.0.4", Eligible: &no,
		Certificate: strings.Repeat("b", 64), NativeArchitecture: "amd64"}
	r.BridgeAPTHint = &BridgeAPTHint{Status: "unverified_local_candidate", Version: "2.91-1+deb13u2", Architecture: "amd64"}
	if !r.valid("inspect", nonce) || r.Mutable() {
		t.Fatal("display-only observation should be valid for inspection without offering apply")
	}
	r.Outcome = "changed"
	r.Certificate, r.NativeArchitecture = "", ""
	if r.valid("apply", nonce) {
		t.Fatal("accepted package hint from apply")
	}
	r.Outcome = "observed"
	r.State = "pristine"
	if r.valid("inspect", nonce) {
		t.Fatal("accepted package hint outside the known helper-missing state")
	}
	r.State = "pristine_missing_dnsmasq"
	r.Certificate, r.NativeArchitecture = strings.Repeat("b", 64), "amd64"
	for _, hint := range []BridgeAPTHint{
		{Status: "verified", Version: "2.91", Architecture: "amd64"},
		{Status: "unverified_local_candidate", Version: "2.91", Architecture: "source"},
		{Status: "unverified_local_candidate", Version: "invalid package version", Architecture: "amd64"},
		{Status: "local_metadata_unavailable", Version: "2.91"},
		{Status: "additional_changes_require_review", Architecture: "amd64"},
	} {
		r.BridgeAPTHint = &hint
		if r.valid("inspect", nonce) {
			t.Fatalf("accepted malformed package hint: %+v", hint)
		}
	}
	r.BridgeAPTHint = &BridgeAPTHint{Status: "local_metadata_unavailable"}
	if !r.valid("inspect", nonce) {
		t.Fatal("nonmutating unavailability status must be displayable")
	}
}

func TestIncusSetupSSHInspect(t *testing.T) {
	for _, scenario := range []string{"success", "wrong-pin", "wrong-nonce", "fake-placement", "missing-certificate"} {
		t.Run(scenario, func(t *testing.T) {
			admin, host := signer(t), signer(t)
			target := Target{Address: "192.0.2.20", Port: 22, User: "bootstrap", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
			local, e := net.Listen("tcp", "127.0.0.1:0")
			if e != nil {
				t.Fatal(e)
			}
			defer local.Close()
			cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
				if ssh.FingerprintSHA256(k) == target.AdminFingerprint {
					return nil, nil
				}
				return nil, Err
			}}
			if scenario == "wrong-pin" {
				cfg.AddHostKey(signer(t))
			} else {
				cfg.AddHostKey(host)
			}
			seen := make(chan bool, 1)
			go func() {
				connected := false
				defer func() { seen <- connected }()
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
				go ssh.DiscardRequests(requests)
				for incoming := range channels {
					if incoming.ChannelType() != "session" {
						return
					}
					ch, reqs, e := incoming.Accept()
					if e != nil {
						return
					}
					defer ch.Close()
					for req := range reqs {
						var p struct{ Command string }
						if req.Type != "exec" || ssh.Unmarshal(req.Payload, &p) != nil || p.Command != "/usr/bin/sudo -n /usr/bin/python3 -I -c '"+strings.ReplaceAll(recipe, "'", "'\"'\"'")+"'" {
							req.Reply(false, nil)
							return
						}
						req.Reply(true, nil)
						raw, _ := io.ReadAll(io.LimitReader(ch, 1025))
						var args []string
						if json.Unmarshal(raw, &args) != nil || len(args) != 4 || args[0] != "inspect" || args[1] != "" || args[2] != "" {
							return
						}
						connected = true
						nonce := args[3]
						if scenario == "wrong-nonce" {
							nonce = strings.Repeat("a", 64)
						}
						allow := scenario == "fake-placement"
						cert := strings.Repeat("b", 64)
						if scenario == "missing-certificate" {
							cert = ""
						}
						json.NewEncoder(ch).Encode(Report{Nonce: nonce, Outcome: "observed", State: "configured", Version: "7.0.2", Eligible: &allow, Certificate: cert})
						ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
						return
					}
				}
			}()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, e = target.run(ctx, admin, nil, func(ctx context.Context, network, addr string) (net.Conn, error) {
				if addr != "192.0.2.20:22" {
					t.Fatalf("unexpected destination %q", addr)
				}
				return (&net.Dialer{}).DialContext(ctx, network, local.Addr().String())
			})
			reached := <-seen
			if (e == nil) != (scenario == "success") {
				t.Fatalf("unexpected result: %v", e)
			}
			if reached == (scenario == "wrong-pin") {
				t.Fatal("unexpected authenticated command execution status")
			}
		})
	}
}
