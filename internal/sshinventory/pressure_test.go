package sshinventory

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func pressureFixture(t *testing.T, response string, noAuth bool) (PressureOptIn, KeyResolver, <-chan string) {
	t.Helper()
	host, hostPin := syntheticRoleSigner(t)
	user, userPin := syntheticRoleSigner(t)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	cfg := &ssh.ServerConfig{NoClientAuth: noAuth, PublicKeyCallback: func(m ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if m.User() != PressureUser || !bytes.Equal(user.PublicKey().Marshal(), key.Marshal()) {
			return nil, ErrInventory
		}
		return nil, nil
	}}
	cfg.AddHostKey(host)
	gotCommand := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		server, channels, global, err := ssh.NewServerConn(conn, cfg)
		if err != nil {
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(global)
		in, ok := <-channels
		if !ok {
			return
		}
		ch, requests, err := in.Accept()
		if err != nil {
			return
		}
		defer ch.Close()
		req, ok := <-requests
		if !ok {
			return
		}
		var exec struct{ Command string }
		valid := in.ChannelType() == "session" && req.Type == "exec" && ssh.Unmarshal(req.Payload, &exec) == nil
		req.Reply(valid, nil)
		if !valid {
			gotCommand <- "invalid request"
			return
		}
		stdin, err := io.ReadAll(io.LimitReader(ch, 1))
		if err != nil || len(stdin) != 0 {
			gotCommand <- "non-empty stdin"
			return
		}
		gotCommand <- exec.Command
		io.WriteString(ch, response)
		ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{}))
	}()
	opt := PressureOptIn{
		Enabled: true,
		Target: Config{Address: "127.0.0.1", Port: uint16(listener.Addr().(*net.TCPAddr).Port),
			User: PressureUser, HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), CredentialRef: "pressure-only"},
		Pins: RolePins{ServerSPKISHA256: hostPin, ClientSPKISHA256: userPin},
	}
	return opt, func(_ context.Context, ref string) (ssh.Signer, error) {
		if ref != "pressure-only" {
			return nil, ErrInventory
		}
		return user, nil
	}, gotCommand
}

func TestPressureClientBindsFixedRequestAndTwoKeys(t *testing.T) {
	opt, resolve, got := pressureFixture(t, "synthetic pressure\n", false)
	client, err := NewPressureClient(opt, resolve)
	if err != nil {
		t.Fatal(err)
	}
	v, err := client.ReadPressure(context.Background())
	if err != nil || string(v.Wire) != "synthetic pressure\n" || v.Observed != opt.Pins {
		t.Fatalf("wire/evidence mismatch: %+v, %v", v, err)
	}
	if command := <-got; command != "garm-host-pressure-v1" {
		t.Fatalf("unexpected command %q", command)
	}
}

func TestPressureClientRejectsNoAuthAndExcessOutput(t *testing.T) {
	for _, tc := range []struct {
		name, wire string
		noAuth     bool
	}{
		{"server accepts none", "synthetic", true},
		{"oversize", strings.Repeat("x", 4097), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			opt, resolve, _ := pressureFixture(t, tc.wire, tc.noAuth)
			client, err := NewPressureClient(opt, resolve)
			if err != nil {
				t.Fatal(err)
			}
			v, err := client.ReadPressure(context.Background())
			if err != ErrInventory || v.Wire != nil || v.Observed != (RolePins{}) {
				t.Fatalf("refused read returned wire or evidence: %+v, %v", v, err)
			}
		})
	}
}

func TestPressureClientRequiresSeparateOptInAndPinnedCredential(t *testing.T) {
	opt, resolve, _ := pressureFixture(t, "synthetic", false)
	disabled := opt
	disabled.Enabled = false
	if _, err := NewPressureClient(disabled, resolve); err != ErrInventory {
		t.Fatal("disabled observer accepted")
	}
	legacy := opt
	legacy.Target.User = "garm-inventory"
	if _, err := NewPressureClient(legacy, resolve); err != ErrInventory {
		t.Fatal("legacy observer accepted")
	}
	rotated, _ := syntheticRoleSigner(t)
	client, err := NewPressureClient(opt, func(context.Context, string) (ssh.Signer, error) { return rotated, nil })
	if err != nil {
		t.Fatal(err)
	}
	v, err := client.ReadPressure(context.Background())
	if err != ErrInventory || v.Wire != nil || v.Observed != (RolePins{}) {
		t.Fatalf("rotated key returned wire or evidence: %+v, %v", v, err)
	}
}
