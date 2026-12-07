package incussetup

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestPreparedConfiguredFacts(t *testing.T) {
	nonce := strings.Repeat("a", 64)
	pin := PreparedConfiguredPin{"192.168.20.5:8443", strings.Repeat("b", 64), "6.0.4"}
	facts := PreparedConfiguredFacts{nonce, pin.ServerVersion, pin.LeafSHA256, "garm-dir", strings.Repeat("c", 64)}
	raw, err := json.Marshal(facts)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := configuredFacts(raw, nonce, pin); err != nil || got != facts {
		t.Fatalf("valid wire reply refused: %+v %v", got, err)
	}
	in := string(raw)
	for _, altered := range []string{
		strings.Replace(in, "root_pool", "Root_Pool", 1),
		strings.Replace(in, "garm-dir", "../etc", 1),
		strings.Replace(in, nonce, strings.Repeat("f", 64), 1),
		strings.Replace(in, pin.LeafSHA256, strings.Repeat("f", 64), 1),
		in + "{}",
		`{"nonce":"again",` + in[1:],
		in[:len(in)-1] + `,"ready":true}`,
	} {
		if _, err := configuredFacts([]byte(altered), nonce, pin); err == nil {
			t.Fatalf("malformed or unbound wire accepted: %s", altered)
		}
	}
}

func TestPreparedConfiguredScopeRefusesBeforeDial(t *testing.T) {
	host, admin := signer(t), signer(t)
	target := Target{Address: "192.0.2.1", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
	b := testCleanBaseline()
	p := PreparedConfiguredPin{"192.168.20.5:8443", strings.Repeat("b", 64), "6.0.4"}
	dial := func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("unapproved observation crossed the dial boundary")
		return nil, Err
	}
	if _, err := target.observePreparedConfigured(context.Background(), admin, b, p, nil, dial); err == nil {
		t.Fatal("nil authorization callback accepted")
	}
	if _, err := target.observePreparedConfigured(context.Background(), admin, b, p, func(context.Context) bool { return false }, dial); err == nil {
		t.Fatal("withdrawn authorization accepted")
	}
	for _, listen := range []string{"localhost:8443", "127.0.0.1:8443", "192.168.20.5:08443", "[fc00::1%eth0]:8443", "[::ffff:192.168.20.5]:8443", "192.168.20.5:0"} {
		p.Listen = listen
		if _, err := target.observePreparedConfigured(context.Background(), admin, b, p, func(context.Context) bool { return true }, dial); err == nil {
			t.Fatalf("bad endpoint accepted: %s", listen)
		}
	}
}

func TestPreparedConfiguredFixedSSHDispatch(t *testing.T) {
	t.Run("report", func(t *testing.T) { checkPreparedConfiguredFixedSSHDispatch(t, true) })
	t.Run("authorization withdrawn after observation", func(t *testing.T) {
		checkPreparedConfiguredFixedSSHDispatch(t, false)
	})
}

func checkPreparedConfiguredFixedSSHDispatch(t *testing.T, allowFinal bool) {
	t.Helper()
	host, admin := signer(t), signer(t)
	target := Target{Address: "192.0.2.1", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(admin.PublicKey())}
	b := testCleanBaseline()
	p := PreparedConfiguredPin{"192.168.20.5:8443", strings.Repeat("b", 64), "6.0.4"}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	result := make(chan error, 1)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != target.User || ssh.FingerprintSHA256(key) != target.AdminFingerprint {
			return nil, Err
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	go func() {
		result <- func() error {
			conn, err := local.Accept()
			if err != nil {
				return err
			}
			defer conn.Close()
			server, channels, req, err := ssh.NewServerConn(conn, cfg)
			if err != nil {
				return err
			}
			defer server.Close()
			go ssh.DiscardRequests(req)
			incoming, ok := <-channels
			if !ok || incoming.ChannelType() != "session" {
				return Err
			}
			ch, requests, err := incoming.Accept()
			if err != nil {
				return err
			}
			defer ch.Close()
			exec, ok := <-requests
			if !ok || exec.Type != "exec" {
				return Err
			}
			var requested struct{ Command string }
			if ssh.Unmarshal(exec.Payload, &requested) != nil || requested.Command != preparedConfiguredCommand() ||
				strings.Contains(requested.Command, p.Listen) {
				return Err
			}
			if err := exec.Reply(true, nil); err != nil {
				return err
			}
			raw, err := io.ReadAll(io.LimitReader(ch, 16385))
			if err != nil {
				return err
			}
			var wire struct {
				Nonce    string        `json:"nonce"`
				Baseline CleanBaseline `json:"baseline"`
				PreparedConfiguredPin
			}
			if len(raw) > 16384 || json.Unmarshal(raw, &wire) != nil || !bridgeCanonicalSHA256(wire.Nonce) ||
				wire.PreparedConfiguredPin != p || wire.Baseline.RecipeSHA256 != RecipeHash() ||
				wire.Baseline.HostProvisionSHA256 != b.HostProvisionSHA256 || wire.Baseline.BootID != b.BootID {
				return Err
			}
			if err := json.NewEncoder(ch).Encode(PreparedConfiguredFacts{wire.Nonce, p.ServerVersion, p.LeafSHA256, "garm-dir", strings.Repeat("c", 64)}); err != nil {
				return err
			}
			_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return err
		}()
	}()
	guards := 0
	out, err := target.observePreparedConfigured(ctx, admin, b, p, func(context.Context) bool {
		guards++
		return guards < 3 || allowFinal
	}, func(c context.Context, _, address string) (net.Conn, error) {
		if address != "192.0.2.1:22" {
			return nil, Err
		}
		return (&net.Dialer{}).DialContext(c, "tcp", local.Addr().String())
	})
	if guards != 3 {
		t.Fatalf("expected pre-dial, post-SSH and final guards, got %d", guards)
	}
	if allowFinal {
		if err != nil || out.RootPool != "garm-dir" {
			t.Fatalf("authorized point-in-time result refused: out=%+v err=%v", out, err)
		}
	} else if err == nil || out != (PreparedConfiguredFacts{}) {
		t.Fatalf("observed facts leaked after withdrawal: out=%+v err=%v", out, err)
	}
	select {
	case err := <-result:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("fixture did not stop")
	}
}
