package incussetup

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const tier2StorageProbeProtocol = "garm-tier2-storage-inspect/v2"
const tier2StorageProbeBudget = 10 * time.Second
const tier2StorageProbeCommand = "/usr/bin/sudo -n -- /usr/local/libexec/garm/garm-tier2-storage-inspect"

type Tier2StorageProbePolicy struct {
	ReceiptSHA256 string `json:"receipt_sha256"`
}

func (p Tier2StorageProbePolicy) Valid() bool { return positiveTier2Pin(p.ReceiptSHA256) }
func positiveTier2Pin(v string) bool          { return bridgeCanonicalSHA256(v) && v != strings.Repeat("0", 64) }

// These are passive observations, not whole-device inventory. When
// IncusReobserved is false, earlier missing/pristine/partial state must
// not be treated as unchanged by the remote probe.
type Tier2StorageProbeEvidence struct {
	Tools           string                     `json:"tools"`
	Module          string                     `json:"module"`
	Imported        string                     `json:"imported"`
	Importables     string                     `json:"importables"`
	IncusReobserved bool                       `json:"incus_reobserved"`
	configuredZFS   tier2ConfiguredZFSEvidence // populated locally; not part of probe wire
}

// Tier2ConfiguredZFSSource names logical Incus settings only, not an
// observed physical pool, a mounted dataset, or permission to use either.
type Tier2ConfiguredZFSSource struct {
	IncusRootPool       string `json:"incus_root_pool"`
	ConfiguredZFSSource string `json:"configured_zfs_source"`
}

type tier2ConfiguredZFSEvidence struct {
	source                          Tier2ConfiguredZFSSource
	id, nonce, certificate, version string
}

func (e Tier2StorageProbeEvidence) ConfiguredZFSSource(targetID string, report Report) (Tier2ConfiguredZFSSource, bool) {
	v := e.configuredZFS
	if !e.IncusReobserved || v.source == (Tier2ConfiguredZFSSource{}) || targetID != v.id ||
		report.State != "configured" || report.RootStorageDriver != "zfs" || report.Nonce != v.nonce ||
		report.Certificate != v.certificate || report.Version != v.version {
		return Tier2ConfiguredZFSSource{}, false
	}
	return v.source, true
}

type tier2StorageProbeRequest struct {
	Protocol     string                  `json:"protocol"`
	Challenge    Tier2StorageChallenge   `json:"challenge"`
	IncusVersion string                  `json:"incus_version"`
	Policy       Tier2StorageProbePolicy `json:"policy"`
}
type tier2StorageProbeReply struct {
	Protocol      string                    `json:"protocol"`
	RequestSHA256 string                    `json:"request_sha256"`
	Evidence      Tier2StorageProbeEvidence `json:"evidence"`
	Inventory     Tier2StorageInventory     `json:"inventory"`
}

// Tier2StorageProbeHostSHA256 derives the scope for the separately reviewed
// deployment receipt. It does not contact the host or confer read rights.
func (t Target) Tier2StorageProbeHostSHA256(targetID string) (string, bool) {
	if !t.Valid() || !bridgeTargetIDPattern.MatchString(targetID) {
		return "", false
	}
	c, ok := tier2StorageChallenge(t, targetID, Tier2StorageIntent{Driver: "dir"}, Report{}, time.Time{}, time.Time{})
	return c.HostSHA256, ok
}

// InspectTier2StorageWithSSHProbeGuarded uses a trusted, local-only receipt
// recheck immediately before the fixed probe connection and again before exec.
// A withheld check leaves only the separately authenticated Incus report.
func (t Target) InspectTier2StorageWithSSHProbeGuarded(ctx context.Context, key ssh.Signer, targetID string, intent Tier2StorageIntent, policy Tier2StorageProbePolicy, stillAuthorized func(context.Context) bool) (Report, Tier2StoragePlan, Tier2StorageProbeEvidence, error) {
	return t.inspectTier2StorageWithProbe(ctx, targetID, intent, policy, stillAuthorized, time.Now,
		func(scope context.Context) (Report, error) { return t.Run(scope, key, nil) },
		func(scope context.Context, wire []byte) ([]byte, error) {
			return t.runTier2StorageReadSSH(scope, key, wire, stillAuthorized, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
		})
}

// ObserveTier2PassiveStorage uses the authenticated report already obtained
// for the current prerequisite review. It does not inspect Incus a second time.
func (t Target) ObserveTier2PassiveStorage(ctx context.Context, key ssh.Signer, targetID string, report Report, policy Tier2StorageProbePolicy, stillAuthorized func(context.Context) bool) Tier2StorageProbeEvidence {
	_, _, evidence, _ := t.inspectTier2StorageWithProbe(ctx, targetID, Tier2StorageIntent{Driver: "zfs"}, policy, stillAuthorized, time.Now,
		func(context.Context) (Report, error) { return report, nil },
		func(scope context.Context, wire []byte) ([]byte, error) {
			return t.runTier2StorageReadSSH(scope, key, wire, stillAuthorized, (&net.Dialer{Timeout: 5 * time.Second}).DialContext)
		})
	return evidence
}
func (t Target) inspectTier2StorageWithProbe(ctx context.Context, targetID string, intent Tier2StorageIntent, policy Tier2StorageProbePolicy, stillAuthorized func(context.Context) bool, clock func() time.Time, inspect func(context.Context) (Report, error), observe func(context.Context, []byte) ([]byte, error)) (Report, Tier2StoragePlan, Tier2StorageProbeEvidence, error) {
	var empty Tier2StorageProbeEvidence
	if ctx == nil || ctx.Err() != nil || !t.Valid() || !intent.Valid() || !bridgeTargetIDPattern.MatchString(targetID) {
		return Report{}, Tier2StoragePlan{}, empty, ErrTier2StorageObservation
	}
	scope, cancel := context.WithTimeout(ctx, tier2StorageProbeBudget)
	defer cancel()
	start := clock()
	report, err := inspect(scope)
	if err != nil || scope.Err() != nil {
		return Report{}, Tier2StoragePlan{}, empty, ErrTier2StorageObservation
	}
	plan, err := PlanTier2ObservedDriver(targetID, intent, report)
	if err != nil {
		return Report{}, Tier2StoragePlan{}, empty, err
	}
	if !policy.Valid() || observe == nil {
		return report, plan, empty, nil
	}
	now := clock()
	if now.Before(start) || now.Sub(start) >= tier2StorageProbeBudget {
		return report, plan, empty, nil
	}
	ceiling := start.Add(tier2StorageProbeBudget)
	if d, ok := scope.Deadline(); ok {
		ceiling = earlierTier2Time(ceiling, d)
	}
	challenge, ok := tier2StorageChallenge(t, targetID, intent, report, start, ceiling)
	if !ok || challenge.ExpiresUnixMS <= now.UnixMilli() {
		return report, plan, empty, nil
	}
	wire, err := json.Marshal(tier2StorageProbeRequest{Protocol: tier2StorageProbeProtocol, Challenge: challenge, IncusVersion: report.Version, Policy: policy})
	if err != nil || !tier2StorageProbeAuthorized(scope, stillAuthorized) {
		return report, plan, empty, nil
	}
	raw, err := observe(scope, wire)
	if ctx.Err() != nil {
		return Report{}, Tier2StoragePlan{}, empty, ErrTier2StorageObservation
	}
	if err != nil || scope.Err() != nil {
		return report, plan, empty, nil
	}
	evidence, inventory, ok := decodeTier2StorageProbe(raw, wire, challenge, clock())
	if !ok {
		return report, plan, empty, nil
	}
	if !evidence.IncusReobserved {
		return report, plan, evidence, nil
	}
	if intent.Driver == "zfs" && challenge.RootDriver == "zfs" && inventory.IncusRoot.Driver == "zfs" &&
		tier2StorageProbeAuthorized(scope, stillAuthorized) {
		observed := clock().UnixMilli()
		if observed >= challenge.NotBeforeUnixMS && observed < challenge.ExpiresUnixMS {
			evidence.configuredZFS = tier2ConfiguredZFSEvidence{
				source: Tier2ConfiguredZFSSource{IncusRootPool: inventory.IncusRoot.Pool, ConfiguredZFSSource: inventory.IncusRoot.Dataset},
				id:     targetID, nonce: report.Nonce, certificate: report.Certificate, version: report.Version,
			}
		}
	}
	// A passive report did not verify physical inventory. Keep the original
	// observation-only plan, even after a logical config re-read.
	return report, plan, evidence, nil
}

func exactTier2ProbeJSON(raw []byte, out any) bool {
	if len(raw) == 0 || len(raw) > 16384 || !uniqueBridgeInputJSONFields(raw) {
		return false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(out) != nil || d.Decode(new(any)) != io.EOF {
		return false
	}
	canonical, err := json.Marshal(out)
	return err == nil && bytes.Equal(canonical, raw)
}
func decodeTier2StorageProbe(raw, wire []byte, ch Tier2StorageChallenge, now time.Time) (Tier2StorageProbeEvidence, Tier2StorageInventory, bool) {
	var r tier2StorageProbeReply
	fail := func() (Tier2StorageProbeEvidence, Tier2StorageInventory, bool) {
		return Tier2StorageProbeEvidence{}, Tier2StorageInventory{}, false
	}
	if !exactTier2ProbeJSON(raw, &r) || now.UnixMilli() < ch.NotBeforeUnixMS || now.UnixMilli() >= ch.ExpiresUnixMS ||
		r.Protocol != tier2StorageProbeProtocol || r.RequestSHA256 != tier2StorageDigest(wire) ||
		r.Inventory.Importables != "not_observed" || r.Inventory.Imported != "unavailable" || len(r.Inventory.Pools) != 0 ||
		r.Evidence.Importables != r.Inventory.Importables || r.Evidence.Imported != r.Inventory.Imported ||
		r.Evidence.Tools != r.Inventory.Tools || r.Evidence.Module != r.Inventory.Module ||
		!validTier2StorageInventory(r.Inventory, ch) {
		return fail()
	}
	if ch.IncusState == "configured" {
		if !r.Evidence.IncusReobserved || r.Inventory.IncusRoot == nil || r.Inventory.IncusRoot.State != "created" {
			return fail()
		}
	} else if r.Evidence.IncusReobserved || r.Inventory.IncusRoot != nil {
		return fail()
	}
	return r.Evidence, r.Inventory, true
}

func (t Target) runTier2StorageReadSSH(ctx context.Context, key ssh.Signer, wire []byte, stillAuthorized func(context.Context) bool, dial func(context.Context, string, string) (net.Conn, error)) ([]byte, error) {
	if !t.Valid() || ctx == nil || ctx.Err() != nil || key == nil || ssh.FingerprintSHA256(key.PublicKey()) != t.AdminFingerprint {
		return nil, ErrTier2StorageObservation
	}
	host, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 {
		return nil, ErrTier2StorageObservation
	}
	if !tier2StorageProbeAuthorized(ctx, stillAuthorized) {
		return nil, ErrTier2StorageObservation
	}
	conn, err := dial(ctx, "tcp", net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port))))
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
	c, ch, rq, err := ssh.NewClientConn(conn, net.JoinHostPort(t.Address, strconv.Itoa(int(t.Port))), &ssh.ClientConfig{User: t.User, Auth: []ssh.AuthMethod{ssh.PublicKeys(key)}, HostKeyCallback: ssh.FixedHostKey(host), HostKeyAlgorithms: []string{ssh.KeyAlgoED25519}})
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
	if !runAuthorizedTier2StorageProbe(ctx, stillAuthorized, remote.Run) {
		return nil, ErrTier2StorageObservation
	}
	return out.Bytes(), nil
}

func tier2StorageProbeAuthorized(ctx context.Context, stillAuthorized func(context.Context) bool) bool {
	return ctx != nil && ctx.Err() == nil && stillAuthorized != nil && stillAuthorized(ctx) && ctx.Err() == nil
}

func runAuthorizedTier2StorageProbe(ctx context.Context, stillAuthorized func(context.Context) bool, run func(string) error) bool {
	return tier2StorageProbeAuthorized(ctx, stillAuthorized) && run(tier2StorageProbeCommand) == nil && ctx.Err() == nil
}
