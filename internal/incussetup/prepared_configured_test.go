package incussetup

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"strings"
	"sync/atomic"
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

type configuredCommissionFixture struct {
	host               ssh.Signer
	operator           ssh.Signer
	principal          ssh.Signer
	target             Target
	baseline           CleanBaseline
	pin                PreparedConfiguredPin
	source             *PreparedConfiguredCommissioningSource
	observer, approver ed25519.PrivateKey
	statement          preparedConfiguredCommissioningStatement
	record             []byte
	withdrawn          atomic.Bool
}

func makeConfiguredCommissionFixture(t *testing.T) *configuredCommissionFixture {
	t.Helper()
	f := &configuredCommissionFixture{host: signer(t), operator: signer(t), principal: signer(t), baseline: testCleanBaseline(),
		pin: PreparedConfiguredPin{"192.168.20.5:8443", strings.Repeat("b", 64), "6.0.4"},
	}
	der := []byte("synthetic public connector")
	f.target = Target{Address: "192.0.2.1", Port: 22, User: "bootstrap",
		HostKey: string(ssh.MarshalAuthorizedKey(f.host.PublicKey())), AdminFingerprint: ssh.FingerprintSHA256(f.operator.PublicKey()),
		Bootstrap: &ConnectorBootstrap{Project: "garm-stock", Listen: f.pin.Listen,
			Fingerprint: preparedDataDigest(der), PublicDER: base64.StdEncoding.EncodeToString(der)},
	}
	op, os, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	rp, rs, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.observer, f.approver = os, rs
	rawBaseline, err := json.Marshal(f.baseline)
	if err != nil {
		t.Fatal(err)
	}
	f.source, err = NewPreparedConfiguredCommissioningSource(PreparedConfiguredCommissioningPins{
		TargetID: "clean-1", ProfileID: "stock-1", SetupDigest: strings.Repeat("7", 64), BaselineSHA256: preparedDataDigest(rawBaseline), RetainedLeafSHA256: f.pin.LeafSHA256,
		InterpreterSHA256: strings.Repeat("8", 64), RootCustodySHA256: strings.Repeat("9", 64),
		ExecutionEnvelopeSHA256: strings.Repeat("a", 64), InstalledObserver: op, OperatorApprover: rp,
	}, func(context.Context) ([]byte, error) {
		if f.withdrawn.Load() {
			return nil, Err
		}
		return f.record, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	s, err := f.source.expectedScope(f.target, f.principal, f.baseline, f.pin)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	f.statement = preparedConfiguredCommissioningStatement{preparedCommissioningSchema, now.Add(-time.Second), now.Add(time.Minute), s}
	f.sign(t)
	return f
}

func (f *configuredCommissionFixture) sign(t *testing.T) {
	t.Helper()
	raw, err := json.Marshal(f.statement)
	if err != nil {
		t.Fatal(err)
	}
	obs := ed25519.Sign(f.observer, preparedObservationMessage(raw))
	rev := ed25519.Sign(f.approver, preparedApprovalMessage(raw, obs))
	f.record, err = json.Marshal(preparedConfiguredCommissioningEnvelope{f.statement, base64.StdEncoding.EncodeToString(obs), base64.StdEncoding.EncodeToString(rev)})
	if err != nil {
		t.Fatal(err)
	}
	f.record = append(f.record, '\n')
}

func TestPreparedConfiguredScopeRefusesBeforeDial(t *testing.T) {
	for _, scenario := range []string{"missing source", "expired", "future", "overlong", "wrong boot", "wrong instance", "wrong helper hash", "wrong interpreter",
		"wrong root custody", "wrong clean env", "wrong principal", "wrong principal key", "wrong target", "wrong journal", "wrong leaf",
		"wrong host key", "wrong owner", "wrong mode", "tampered signature", "wrong signing key", "withdrawn", "held journal", "admin key reuse", "duplicate field"} {
		t.Run(scenario, func(t *testing.T) {
			f := makeConfiguredCommissionFixture(t)
			authorized := true
			key := f.principal
			switch scenario {
			case "missing source":
				f.source = nil
			case "expired":
				f.statement.ObservedAt = f.statement.ObservedAt.Add(-time.Minute)
				f.statement.ExpiresAt = f.statement.ObservedAt.Add(time.Second)
			case "future":
				f.statement.ObservedAt = f.statement.ObservedAt.Add(time.Minute)
			case "overlong":
				f.statement.ExpiresAt = f.statement.ObservedAt.Add(preparedCommissioningTTL + time.Second)
			case "wrong boot":
				f.statement.Scope.BootID = "704c99fe-b941-4ab5-8255-8563e6eac2d6"
			case "wrong instance":
				f.statement.Scope.ProvisionSHA256 = strings.Repeat("c", 64)
			case "wrong helper hash":
				f.statement.Scope.HelperSHA256 = strings.Repeat("c", 64)
			case "wrong interpreter":
				f.statement.Scope.InterpreterSHA256 = strings.Repeat("c", 64)
			case "wrong root custody":
				f.statement.Scope.RootCustodySHA256 = strings.Repeat("c", 64)
			case "wrong clean env":
				f.statement.Scope.ExecutionEnvelopeSHA256 = strings.Repeat("c", 64)
			case "wrong principal":
				f.statement.Scope.Principal = "bootstrap"
			case "wrong principal key":
				f.statement.Scope.PrincipalKey = f.target.AdminFingerprint
			case "wrong target":
				f.statement.Scope.TargetID = "other"
			case "wrong journal":
				f.statement.Scope.SetupDigest = strings.Repeat("c", 64)
			case "wrong leaf":
				f.statement.Scope.LeafSHA256 = strings.Repeat("c", 64)
			case "wrong host key":
				f.statement.Scope.HostKey = f.target.AdminFingerprint
			case "wrong owner":
				f.statement.Scope.HelperUID = 1000
			case "wrong mode":
				f.statement.Scope.HelperMode = "0755"
			case "wrong signing key":
				f.approver = f.observer
			case "withdrawn":
				f.withdrawn.Store(true)
			case "held journal":
				authorized = false
			case "admin key reuse":
				key = f.operator
			}
			f.sign(t)
			if scenario == "tampered signature" {
				var envelope preparedConfiguredCommissioningEnvelope
				if err := json.Unmarshal(f.record, &envelope); err != nil {
					t.Fatal(err)
				}
				envelope.ApprovalSignature = base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
				raw, _ := json.Marshal(envelope)
				f.record = append(raw, '\n')
			}
			if scenario == "duplicate field" {
				f.record = append([]byte(`{"operator_approver_signature":"untrusted",`), f.record[1:]...)
			}
			if _, err := f.target.observePreparedConfigured(context.Background(), key, f.baseline, f.pin, f.source, func(context.Context) bool { return authorized },
				func(context.Context, string, string) (net.Conn, error) {
					t.Fatal("unqualified observation attempted to dial")
					return nil, Err
				}); err == nil {
				t.Fatal("unqualified observation accepted")
			}
		})
	}
	f := makeConfiguredCommissionFixture(t)
	if _, err := f.target.ObservePreparedConfigured(context.Background(), f.operator, f.baseline, f.pin, func(context.Context) bool { return true }); err == nil {
		t.Fatal("old bool-only admin interpreter path remained available")
	}
}

func TestPreparedConfiguredFixedSSHDispatch(t *testing.T) {
	for _, scenario := range []string{"report", "withdrawn after auth", "withdrawn after response", "local journal held after response"} {
		t.Run(scenario, func(t *testing.T) { checkPreparedConfiguredFixedSSHDispatch(t, scenario) })
	}
}

func checkPreparedConfiguredFixedSSHDispatch(t *testing.T, scenario string) {
	t.Helper()
	f := makeConfiguredCommissionFixture(t)
	target, b, p := f.target, f.baseline, f.pin
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer local.Close()
	result := make(chan error, 1)
	cfg := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != PreparedConfiguredPrincipal || ssh.FingerprintSHA256(key) != ssh.FingerprintSHA256(f.principal.PublicKey()) {
			return nil, Err
		}
		if scenario == "withdrawn after auth" {
			f.withdrawn.Store(true)
		}
		return nil, nil
	}}
	cfg.AddHostKey(f.host)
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
			if scenario == "withdrawn after auth" {
				if ok {
					return Err
				}
				return nil
			}
			if !ok || exec.Type != "exec" {
				return Err
			}
			var requested struct{ Command string }
			if ssh.Unmarshal(exec.Payload, &requested) != nil || requested.Command != PreparedConfiguredHelperPath ||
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
			if scenario == "withdrawn after response" {
				f.withdrawn.Store(true)
			}
			_, err = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{0}))
			return err
		}()
	}()
	guards := 0
	out, err := target.observePreparedConfigured(ctx, f.principal, b, p, f.source, func(context.Context) bool {
		guards++
		return guards < 3 || scenario != "local journal held after response"
	}, func(c context.Context, _, address string) (net.Conn, error) {
		if address != "192.0.2.1:22" {
			return nil, Err
		}
		return (&net.Dialer{}).DialContext(c, "tcp", local.Addr().String())
	})
	wantGuards := 3
	if scenario == "withdrawn after auth" {
		wantGuards = 1
	}
	if scenario == "withdrawn after response" {
		wantGuards = 2
	}
	if guards != wantGuards {
		t.Fatalf("expected %d live journal cutoffs, got %d", wantGuards, guards)
	}
	if scenario == "report" {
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
