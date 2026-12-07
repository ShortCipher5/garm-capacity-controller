package incussetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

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

// ObservePreparedConfigured retains the old uncommissioned signature only
// while the gateway has no installed authority provider. It never connects.
func (t Target) ObservePreparedConfigured(context.Context, ssh.Signer, CleanBaseline, PreparedConfiguredPin, func(context.Context) bool) (PreparedConfiguredFacts, error) {
	return PreparedConfiguredFacts{}, Err
}

// ObservePreparedConfiguredCommissioned requests the one fixed executable over
// the independently commissioned restricted SSH principal. Source proofs
// cannot replace the caller's current journal and retained-anchor check,
// and the current local check alone cannot enable dispatch.
func (t Target) ObservePreparedConfiguredCommissioned(ctx context.Context, key ssh.Signer, baseline CleanBaseline,
	pin PreparedConfiguredPin, source *PreparedConfiguredCommissioningSource, stillAuthorized func(context.Context) bool,
) (PreparedConfiguredFacts, error) {
	return t.observePreparedConfigured(ctx, key, baseline, pin, source, stillAuthorized,
		(&net.Dialer{Timeout: 5 * time.Second}).DialContext)
}

func (t Target) observePreparedConfigured(ctx context.Context, key ssh.Signer, baseline CleanBaseline, pin PreparedConfiguredPin,
	source *PreparedConfiguredCommissioningSource, stillAuthorized func(context.Context) bool, dial func(context.Context, string, string) (net.Conn, error),
) (PreparedConfiguredFacts, error) {
	var z PreparedConfiguredFacts
	now := time.Now()
	if ctx == nil || ctx.Err() != nil || !t.Valid() || !baseline.Valid(now) || source == nil || stillAuthorized == nil || dial == nil {
		return z, Err
	}
	expected, err := source.expectedScope(t, key, baseline, pin)
	if err != nil {
		return z, Err
	}
	deadline := now.Add(30 * time.Second)
	if baseline.ExpiresAt.Before(deadline) {
		deadline = baseline.ExpiresAt
	}
	ctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	// Never initiate any network activity on absent, expired, unsigned or
	// withdrawn authority, even if the ordinary setup/admin route is valid.
	before, err := source.current(ctx, expected, time.Now())
	if err != nil || ctx.Err() != nil {
		return z, Err
	}
	if before.expiresAt.Before(deadline) {
		var cancelReceipt context.CancelFunc
		ctx, cancelReceipt = context.WithDeadline(ctx, before.expiresAt)
		defer cancelReceipt()
	}
	guard := func() bool {
		now, err := source.current(ctx, expected, time.Now())
		return err == nil && now == before && ctx.Err() == nil && stillAuthorized(ctx) && ctx.Err() == nil
	}
	if !guard() {
		return z, Err
	}
	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil || ctx.Err() != nil {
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
		User: PreparedConfiguredPrincipal, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host),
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
	if !guard() || session.Run(PreparedConfiguredHelperPath) != nil || !guard() || !baseline.Valid(time.Now()) {
		return z, Err
	}
	return configuredFacts(out.Bytes(), request.Nonce, pin)
}
