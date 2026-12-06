package incussetup

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const tier2StorageProbeProtocol = "garm-tier2-zfs-ssh-read-only/v1"
const tier2StorageProbeBudget = 10 * time.Second

//go:embed tier2_zfs_probe.py
var tier2StorageProbeSource string

// Tier2StorageProbePolicy is private deployment configuration. The selected
// target enrolls its machine ID and exact Debian/host OpenZFS executable
// bytes independently. Never learn these pins from the response or browser.
type Tier2StorageProbePolicy struct {
	MachineIDSHA256 string `json:"machine_id_sha256"`
	ZPoolSHA256     string `json:"zpool_sha256"`
	ZFSSHA256       string `json:"zfs_sha256"`
}

func (p Tier2StorageProbePolicy) Valid() bool {
	return positiveTier2Pin(p.MachineIDSHA256) && positiveTier2Pin(p.ZPoolSHA256) &&
		positiveTier2Pin(p.ZFSSHA256) && p.ZPoolSHA256 != p.ZFSSHA256
}
func positiveTier2Pin(v string) bool { return bridgeCanonicalSHA256(v) && v != strings.Repeat("0", 64) }

type tier2StorageProbeRequest struct {
	Protocol     string                  `json:"protocol"`
	Challenge    Tier2StorageChallenge   `json:"challenge"`
	IncusVersion string                  `json:"incus_version"`
	Policy       Tier2StorageProbePolicy `json:"policy"`
}

type tier2StorageProbeReply struct {
	Protocol      string                `json:"protocol"`
	RequestSHA256 string                `json:"request_sha256"`
	Inventory     Tier2StorageInventory `json:"inventory"`
}

// ReviewTier2StorageWithSSHProbe composes the existing server-owned inspection
// result with a separate target-pinned read-only SSH session. Use the Report
// received from Target.Run/InspectWithBridgeDependencyReview within the same
// request; do not pass browser JSON. On missing, stale or unsupported probes
// it returns only the original conservative driver projection. It never
// calls the remote apply recipe, commissions the tools, reads label devices,
// infers what disks are empty, or grants scaling/write qualifications.
func (t Target) ReviewTier2StorageWithSSHProbe(ctx context.Context, key ssh.Signer, targetID string, intent Tier2StorageIntent, report Report, policy Tier2StorageProbePolicy) (Tier2StoragePlan, error) {
	return t.reviewTier2StorageWithProbe(ctx, targetID, intent, report, policy, time.Now, func(scope context.Context, wire []byte) ([]byte, error) {
		return t.runTier2StorageReadSSH(scope, key, wire, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
	})
}

func (t Target) reviewTier2StorageWithProbe(ctx context.Context, targetID string, intent Tier2StorageIntent, report Report, policy Tier2StorageProbePolicy, clock func() time.Time, observe func(context.Context, []byte) ([]byte, error)) (Tier2StoragePlan, error) {
	plan, err := PlanTier2ObservedDriver(targetID, intent, report)
	if err != nil || ctx == nil || ctx.Err() != nil || !t.Valid() {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	if !policy.Valid() || observe == nil {
		return plan, nil
	}
	start := clock()
	scope, cancel := context.WithTimeout(ctx, tier2StorageProbeBudget)
	defer cancel()
	ceiling := start.Add(tier2StorageProbeBudget)
	if d, ok := scope.Deadline(); ok {
		ceiling = earlierTier2Time(ceiling, d)
	}
	challenge, ok := tier2StorageChallenge(t, targetID, intent, report, start, ceiling)
	if !ok || challenge.ExpiresUnixMS <= challenge.NotBeforeUnixMS {
		return plan, nil
	}
	request := tier2StorageProbeRequest{Protocol: tier2StorageProbeProtocol, Challenge: challenge, IncusVersion: report.Version, Policy: policy}
	wire, err := json.Marshal(request)
	if err != nil {
		return plan, nil
	}
	raw, err := observe(scope, wire)
	if ctx.Err() != nil {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	if err != nil || scope.Err() != nil {
		return plan, nil
	}
	inventory, ok := decodeTier2StorageProbe(raw, wire, challenge, clock())
	if !ok {
		return plan, nil
	}
	return classifyTier2Storage(targetID, intent, report, &inventory), nil
}

func decodeTier2StorageProbe(raw, wire []byte, challenge Tier2StorageChallenge, now time.Time) (Tier2StorageInventory, bool) {
	var out tier2StorageProbeReply
	if len(raw) == 0 || len(raw) > tier2StorageMaxBytes || now.UnixMilli() < challenge.NotBeforeUnixMS || now.UnixMilli() >= challenge.ExpiresUnixMS {
		return out.Inventory, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if !uniqueBridgeInputJSONFields(raw) || decoder.Decode(&out) != nil || decoder.Decode(new(any)) != io.EOF {
		return Tier2StorageInventory{}, false
	}
	if out.Protocol != tier2StorageProbeProtocol || out.RequestSHA256 != tier2StorageDigest(wire) ||
		out.Inventory.Importables != "not_observed" || !validTier2StorageInventory(out.Inventory, challenge) ||
		(challenge.IncusState == "configured" && (out.Inventory.IncusRoot == nil || out.Inventory.IncusRoot.State != "created")) {
		return Tier2StorageInventory{}, false
	}
	return out.Inventory, true
}

func (t Target) runTier2StorageReadSSH(ctx context.Context, key ssh.Signer, wire []byte, dial func(context.Context, string, string) (net.Conn, error)) ([]byte, error) {
	if !t.Valid() || ctx == nil || ctx.Err() != nil || key == nil || ssh.FingerprintSHA256(key.PublicKey()) != t.AdminFingerprint {
		return nil, ErrTier2StorageObservation
	}
	host, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 {
		return nil, ErrTier2StorageObservation
	}
	address := net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port)))
	conn, err := dial(ctx, "tcp", address)
	if err != nil {
		return nil, ErrTier2StorageObservation
	}
	defer conn.Close()
	deadline, ok := ctx.Deadline()
	if !ok || conn.SetDeadline(deadline) != nil {
		return nil, ErrTier2StorageObservation
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c, ch, rq, err := ssh.NewClientConn(conn, address, &ssh.ClientConfig{User: t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}})
	if err != nil {
		return nil, ErrTier2StorageObservation
	}
	client := ssh.NewClient(c, ch, rq)
	defer client.Close()
	remote, err := client.NewSession()
	if err != nil {
		return nil, ErrTier2StorageObservation
	}
	defer remote.Close()
	remote.Stdin = bytes.NewReader(wire)
	out := new(capBuffer)
	remote.Stdout = out
	remote.Stderr = io.Discard
	// Only the compiled-in source reaches the command string. Pins and the
	// challenge are bounded stdin data and never appear in remote native argv.
	cmd := "/usr/bin/sudo -n /usr/bin/python3 -I -c '" + strings.ReplaceAll(tier2StorageProbeSource, "'", "'\"'\"'") + "'"
	if remote.Run(cmd) != nil || ctx.Err() != nil {
		return nil, ErrTier2StorageObservation
	}
	return out.Bytes(), nil
}
