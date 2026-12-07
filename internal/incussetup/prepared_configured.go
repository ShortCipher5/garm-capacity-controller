package incussetup

import (
	"bytes"
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

//go:embed prepared_configured.py
var preparedConfiguredRecipe string

// PreparedConfiguredPin is independent protected enrollment input, never a
// requested endpoint or a leaf returned by the same witness. It is scoped to
// a Tier 2 stock-dir prepared host and has no authority to change it.
type PreparedConfiguredPin struct {
	Listen        string `json:"listen"`
	LeafSHA256    string `json:"leaf_sha256"`
	ServerVersion string `json:"server_version"`
}

var configuredServerVersion = regexp.MustCompile(`^[67]\.[0-9]+(?:\.[0-9]+)?(?:[-+][A-Za-z0-9.+~-]+)?$`)
var configuredRootPool = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`)
var configuredPrivatePrefixes = []netip.Prefix{
	netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"), netip.MustParsePrefix("fc00::/7"),
}

func (p PreparedConfiguredPin) valid() bool {
	listen, err := netip.ParseAddrPort(p.Listen)
	if err != nil || listen.Port() == 0 || listen.String() != p.Listen || !bridgeCanonicalSHA256(p.LeafSHA256) ||
		len(p.ServerVersion) > 80 || !configuredServerVersion.MatchString(p.ServerVersion) {
		return false
	}
	for _, prefix := range configuredPrivatePrefixes {
		if prefix.Contains(listen.Addr()) {
			return true
		}
	}
	return false
}

// PreparedConfiguredFacts holds point-in-time observations only: the exact
// installed package state, configured default dir pool and the observed TLS
// peer leaf matching the commissioned daemon. It is not a readiness result,
// physical storage proof, OS process identity, or collector authorization.
type PreparedConfiguredFacts struct {
	Nonce              string `json:"nonce"`
	ServerVersion      string `json:"server_version"`
	LeafSHA256         string `json:"leaf_sha256"`
	RootPool           string `json:"root_pool"`
	PackageStateSHA256 string `json:"package_state_sha256"`
}

func configuredFacts(raw []byte, nonce string, pin PreparedConfiguredPin) (PreparedConfiguredFacts, error) {
	if !bridgeCanonicalSHA256(nonce) || !pin.valid() || !uniqueBridgeInputJSONFields(raw) {
		return PreparedConfiguredFacts{}, Err
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 {
		return PreparedConfiguredFacts{}, Err
	}
	type pair struct {
		name string
		dest *string
	}
	var z PreparedConfiguredFacts
	for _, item := range []pair{
		{"nonce", &z.Nonce}, {"server_version", &z.ServerVersion}, {"leaf_sha256", &z.LeafSHA256},
		{"root_pool", &z.RootPool}, {"package_state_sha256", &z.PackageStateSHA256},
	} {
		value, ok := fields[item.name]
		if !ok || len(value) < 3 || value[0] != '"' || json.Unmarshal(value, item.dest) != nil {
			return PreparedConfiguredFacts{}, Err
		}
	}
	if z.Nonce != nonce || z.ServerVersion != pin.ServerVersion || z.LeafSHA256 != pin.LeafSHA256 ||
		!configuredRootPool.MatchString(z.RootPool) || !bridgeCanonicalSHA256(z.PackageStateSHA256) {
		return PreparedConfiguredFacts{}, Err
	}
	return z, nil
}

// ObservePreparedConfigured is intentionally an unmounted companion. Its
// caller must independently bind the protected baseline and enrolled listener
// to this exact pinned SSH target, and validate the current approval in
// stillAuthorized. It uses the existing operator SSH account without changing
// login or sudo permissions. Never retry it as a package/apply operation.
func (t Target) ObservePreparedConfigured(ctx context.Context, key ssh.Signer, baseline CleanBaseline, pin PreparedConfiguredPin, stillAuthorized func(context.Context) bool) (PreparedConfiguredFacts, error) {
	return t.observePreparedConfigured(ctx, key, baseline, pin, stillAuthorized,
		(&net.Dialer{Timeout: 5 * time.Second}).DialContext)
}

func (t Target) observePreparedConfigured(ctx context.Context, key ssh.Signer, baseline CleanBaseline, pin PreparedConfiguredPin,
	stillAuthorized func(context.Context) bool, dial func(context.Context, string, string) (net.Conn, error),
) (PreparedConfiguredFacts, error) {
	var z PreparedConfiguredFacts
	now := time.Now()
	if ctx == nil || !t.Valid() || key == nil || t.AdminFingerprint != ssh.FingerprintSHA256(key.PublicKey()) ||
		!baseline.Valid(now) || !pin.valid() || stillAuthorized == nil || dial == nil {
		return z, Err
	}
	deadline := now.Add(30 * time.Second)
	if baseline.ExpiresAt.Before(deadline) {
		deadline = baseline.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	guard := func() bool { return ctx.Err() == nil && stillAuthorized(ctx) && ctx.Err() == nil }
	if !guard() {
		return z, Err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return z, Err
	}
	request := struct {
		Baseline CleanBaseline `json:"baseline"`
		Nonce    string        `json:"nonce"`
		PreparedConfiguredPin
	}{baseline, hex.EncodeToString(nonce), pin}
	raw, err := json.Marshal(request)
	if err != nil {
		return z, Err
	}
	address := net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port)))
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return z, Err
	}
	defer conn.Close()
	deadline, _ = ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return z, Err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	host, _ := hostbootstrap.PublicKey(t.HostKey)
	c, ch, req, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User: t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	})
	if err != nil {
		return z, Err
	}
	client := ssh.NewClient(c, ch, req)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return z, Err
	}
	defer session.Close()
	out := new(capBuffer)
	session.Stdin, session.Stdout, session.Stderr = bytes.NewReader(raw), out, io.Discard
	if !guard() || session.Run(preparedConfiguredCommand()) != nil || !guard() || !baseline.Valid(time.Now()) {
		return z, Err
	}
	return configuredFacts(out.Bytes(), request.Nonce, pin)
}

func preparedConfiguredCommand() string {
	// Execute the compiled-in original recipe as a library with its __main__
	// entry point inactive. The companion is the only dispatched entry point.
	// Requests are JSON on stdin and never part of the shell command.
	loader := "import base64\n_recipe = {'__name__': '_pinned_onboarding_recipe'}\n" +
		"exec(compile(base64.b64decode('" + base64.StdEncoding.EncodeToString([]byte(recipe)) +
		"'), '<pinned onboarding recipe>', 'exec'), _recipe)\n"
	source := loader + preparedConfiguredRecipe
	return "/usr/bin/sudo -n /usr/bin/python3 -I -c '" + strings.ReplaceAll(source, "'", "'\"'\"'") + "'"
}
