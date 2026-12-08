package incussetup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const (
	tier2MonitorProbeProtocol  = "garm-tier2-monitor-inspect/v1"
	tier2MonitorProbePrincipal = "garm-tier2-monitor-inspect"
	tier2MonitorProbeCommand   = "/usr/local/libexec/garm/garm-tier2-monitor-inspect"
	tier2MonitorProbeBudget    = 8 * time.Second
)

type Tier2MonitorProbePolicy struct {
	ReceiptSHA256 string `json:"receipt_sha256"`
}

func (p Tier2MonitorProbePolicy) Valid() bool { return positiveTier2Pin(p.ReceiptSHA256) }

type tier2MonitorProbeChallenge struct {
	Protocol        string `json:"protocol"`
	TargetID        string `json:"target_id"`
	HostSHA256      string `json:"host_sha256"`
	Nonce           string `json:"nonce"`
	Collector       string `json:"collector"`
	NotBeforeUnixMS int64  `json:"not_before_unix_ms"`
	ExpiresUnixMS   int64  `json:"expires_unix_ms"`
}

type tier2MonitorProbeRequest struct {
	Protocol  string                     `json:"protocol"`
	Challenge tier2MonitorProbeChallenge `json:"challenge"`
	Policy    Tier2MonitorProbePolicy    `json:"policy"`
}

type tier2MonitorProbeReply struct {
	Protocol        string `json:"protocol"`
	RequestSHA256   string `json:"request_sha256"`
	MachineIDSHA256 string `json:"machine_id_sha256"`
	BootID          string `json:"boot_id"`
	Collector       string `json:"collector"`
	ArtifactSHA256  string `json:"artifact_sha256,omitempty"`
	Complete        bool   `json:"complete"`
	Installed       bool   `json:"installed"`
	ActivationKnown bool   `json:"activation_known"`
	Active          bool   `json:"active"`
}

// Tier2MonitorProbeHostSHA256 binds the pinned SSH host key, address, port,
// target ID and dedicated restricted monitor principal into the commissioning
// receipt scope. It never uses the setup/admin SSH key or broad shell access.
func (t Target) Tier2MonitorProbeHostSHA256(targetID, restrictedKeyFP string) (string, bool) {
	if !t.Valid() || !bridgeTargetIDPattern.MatchString(targetID) || !bridgeSSHFingerprint(restrictedKeyFP) ||
		restrictedKeyFP == t.AdminFingerprint {
		return "", false
	}
	host, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 {
		return "", false
	}
	hostFP := ssh.FingerprintSHA256(host)
	if hostFP == restrictedKeyFP {
		return "", false
	}
	raw, err := json.Marshal([]any{
		tier2MonitorProbeProtocol, targetID, t.Address, t.Port,
		tier2MonitorProbePrincipal, hostFP, restrictedKeyFP,
	})
	if err != nil {
		return "", false
	}
	return tier2StorageDigest(raw), true
}

// InspectTier2MonitorWithSSHProbeGuarded queries the fixed, zero-argument
// read-only monitor inspector over the dedicated restricted SSH principal.
// The local commissioning guard is rechecked before dial, before exec, and
// after reply; missing/withdrawn authority never contacts the host.
func (t Target) InspectTier2MonitorWithSSHProbeGuarded(ctx context.Context, key ssh.Signer, targetID string,
	target Tier2MonitorTarget, policy Tier2MonitorProbePolicy, stillAuthorized func(context.Context) bool,
) (Tier2MonitorInventory, error) {
	return t.inspectTier2MonitorWithSSHProbe(ctx, key, targetID, target, policy, stillAuthorized, time.Now,
		(&net.Dialer{Timeout: 4 * time.Second}).DialContext)
}

func (t Target) inspectTier2MonitorWithSSHProbe(ctx context.Context, key ssh.Signer, targetID string,
	target Tier2MonitorTarget, policy Tier2MonitorProbePolicy, stillAuthorized func(context.Context) bool,
	clock func() time.Time, dial func(context.Context, string, string) (net.Conn, error),
) (Tier2MonitorInventory, error) {
	var empty Tier2MonitorInventory
	if ctx == nil || ctx.Err() != nil || !t.Valid() || key == nil || key.PublicKey().Type() != ssh.KeyAlgoED25519 ||
		!policy.Valid() || stillAuthorized == nil || clock == nil || dial == nil ||
		target.HostID == "" || target.Collector != Tier2PressureCollector || target.Activation != Tier2MonitorFixedSSH {
		return empty, errTier2MonitorProbeUnavailable
	}
	restrictedFP := ssh.FingerprintSHA256(key.PublicKey())
	hostSHA, ok := t.Tier2MonitorProbeHostSHA256(targetID, restrictedFP)
	if !ok {
		return empty, errTier2MonitorProbeUnavailable
	}
	scope, cancel := context.WithTimeout(ctx, tier2MonitorProbeBudget)
	defer cancel()
	start := clock()
	ceiling := start.Add(tier2MonitorProbeBudget)
	if d, hasDeadline := scope.Deadline(); hasDeadline && d.Before(ceiling) {
		ceiling = d
	}
	if ceiling.UnixMilli() <= start.UnixMilli() {
		return empty, errTier2MonitorProbeUnavailable
	}
	nonceBytes := make([]byte, 32)
	if _, err := rand.Read(nonceBytes); err != nil {
		return empty, errTier2MonitorProbeUnavailable
	}
	challenge := tier2MonitorProbeChallenge{
		Protocol:        tier2MonitorProbeProtocol,
		TargetID:        targetID,
		HostSHA256:      hostSHA,
		Nonce:           hex.EncodeToString(nonceBytes),
		Collector:       target.Collector,
		NotBeforeUnixMS: start.UnixMilli(),
		ExpiresUnixMS:   ceiling.UnixMilli(),
	}
	wire, err := json.Marshal(tier2MonitorProbeRequest{
		Protocol:  tier2MonitorProbeProtocol,
		Challenge: challenge,
		Policy:    policy,
	})
	if err != nil || !stillAuthorized(scope) || scope.Err() != nil {
		return empty, errTier2MonitorProbeUnavailable
	}
	raw, err := t.runTier2MonitorReadSSH(scope, key, wire, stillAuthorized, dial)
	if err != nil || scope.Err() != nil || !stillAuthorized(scope) {
		return empty, errTier2MonitorProbeUnavailable
	}
	now := clock()
	reply, ok := decodeTier2MonitorProbeReply(raw, wire, challenge, now)
	if !ok || !stillAuthorized(scope) {
		return empty, errTier2MonitorProbeUnavailable
	}
	return Tier2MonitorInventory{
		HostID:          target.HostID,
		MachineIDSHA256: reply.MachineIDSHA256,
		BootID:          reply.BootID,
		Collector:       reply.Collector,
		ArtifactSHA256:  reply.ArtifactSHA256,
		Activation:      Tier2MonitorFixedSSH,
		ObservedAt:      now,
		Complete:        reply.Complete,
		Installed:       reply.Installed,
		ActivationKnown: reply.ActivationKnown,
		Active:          reply.Active,
	}, nil
}

func decodeTier2MonitorProbeReply(raw, wire []byte, ch tier2MonitorProbeChallenge, now time.Time) (tier2MonitorProbeReply, bool) {
	var r tier2MonitorProbeReply
	if !exactTier2ProbeJSON(raw, &r) || now.UnixMilli() < ch.NotBeforeUnixMS || now.UnixMilli() >= ch.ExpiresUnixMS ||
		r.Protocol != tier2MonitorProbeProtocol || r.RequestSHA256 != tier2StorageDigest(wire) ||
		!positiveTier2Pin(r.MachineIDSHA256) || !cleanBootID.MatchString(r.BootID) ||
		r.BootID == "00000000-0000-0000-0000-000000000000" || r.Collector != ch.Collector {
		return tier2MonitorProbeReply{}, false
	}
	if !r.Installed {
		if r.ArtifactSHA256 != "" || r.Active {
			return tier2MonitorProbeReply{}, false
		}
	} else if !positiveTier2Pin(r.ArtifactSHA256) {
		return tier2MonitorProbeReply{}, false
	}
	return r, true
}

func (t Target) runTier2MonitorReadSSH(ctx context.Context, key ssh.Signer, wire []byte,
	stillAuthorized func(context.Context) bool, dial func(context.Context, string, string) (net.Conn, error),
) ([]byte, error) {
	if !t.Valid() || ctx == nil || ctx.Err() != nil || key == nil || stillAuthorized == nil || !stillAuthorized(ctx) {
		return nil, errTier2MonitorProbeUnavailable
	}
	host, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 {
		return nil, errTier2MonitorProbeUnavailable
	}
	address := net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port)))
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c, ch, rq, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{
		User:              tier2MonitorProbePrincipal,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback:   ssh.FixedHostKey(host),
		HostKeyAlgorithms: []string{ssh.KeyAlgoED25519},
	})
	if err != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	client := ssh.NewClient(c, ch, rq)
	defer client.Close()
	session, err := client.NewSession()
	if err != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	defer session.Close()
	session.Stdin = bytes.NewReader(wire)
	out := new(capBuffer)
	session.Stdout = out
	session.Stderr = io.Discard
	if !stillAuthorized(ctx) || ctx.Err() != nil || session.Run(tier2MonitorProbeCommand) != nil || ctx.Err() != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	return out.Bytes(), nil
}
