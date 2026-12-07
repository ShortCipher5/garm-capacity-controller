//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const BridgeTargetProtocol = "garm-bridge-target/v2"
const bridgeTargetFrameMax = 16 << 10
const bridgeTargetExchangeMax = 30 * time.Second

var ErrBridgeTargetExchange = errors.New("bridge target exchange not verified; never retry an uncertain dispatch")

type BridgeTargetRequest struct {
	Protocol  string                              `json:"protocol"`
	Method    string                              `json:"method"`
	Challenge *BridgePrerequisiteWitnessChallenge `json:"challenge,omitempty"`
	Witness   []byte                              `json:"witness,omitempty"`
	Approval  *BridgePrerequisiteApplyApproval    `json:"approval,omitempty"`
}

type BridgeTargetResponse struct {
	Protocol string                         `json:"protocol"`
	Method   string                         `json:"method"`
	Status   string                         `json:"status"`
	Witness  []byte                         `json:"witness,omitempty"`
	Result   *BridgePrerequisiteApplyResult `json:"result,omitempty"`
}

func (r BridgeTargetRequest) valid() bool {
	if r.Approval != nil && (len(r.Approval.Signature) != ed25519.SignatureSize ||
		r.Approval.Statement.Protocol != bridgeInstallApprovalProtocol || !bridgeCanonicalSHA256(r.Approval.Statement.MachineIDSHA256) ||
		!bridgeCanonicalSHA256(r.Approval.Statement.AttemptSHA256) || !bridgeCanonicalSHA256(r.Approval.Statement.PlanSHA256)) {
		return false
	}
	if r.Protocol != BridgeTargetProtocol || r.Challenge != nil && !bridgeCanonicalSHA256(r.Challenge.MachineIDSHA256) {
		return false
	}
	switch r.Method {
	case "produce":
		return r.Challenge != nil && len(r.Witness) == 0 && r.Approval == nil
	case "dispatch":
		return r.Challenge != nil && len(r.Witness) > 0 && len(r.Witness) <= bridgePrerequisiteWorkerLimit && r.Approval != nil &&
			r.Challenge.MachineIDSHA256 == r.Approval.Statement.MachineIDSHA256
	case "receipt":
		return r.Challenge == nil && len(r.Witness) == 0 && r.Approval != nil
	}
	return false
}

func (r BridgeTargetResponse) validFor(q BridgeTargetRequest) bool {
	if r.Protocol != q.Protocol || r.Method != q.Method {
		return false
	}
	if r.Status == "withheld" {
		return r.Result == nil && len(r.Witness) == 0 && q.Method != "dispatch"
	}
	if r.Status != "ok" {
		return false
	}
	if q.Method == "produce" {
		return len(r.Witness) > 0 && len(r.Witness) <= bridgePrerequisiteWorkerLimit && r.Result == nil
	}
	if len(r.Witness) != 0 || r.Result == nil {
		return false
	}
	s := q.Approval.Statement
	v := r.Result
	if v.AttemptSHA256 != s.AttemptSHA256 || v.PlanSHA256 != s.PlanSHA256 {
		return false
	}
	switch v.State {
	case BridgeApplyVerifiedFiniteClosure:
		return bridgeCanonicalSHA256(v.AfterStatusSHA256) && bridgeCanonicalSHA256(v.ClosureSHA256)
	case BridgeApplyPossibleEffectHold:
		return v.AfterStatusSHA256 == "" && v.ClosureSHA256 == ""
	case BridgeApplyRefusedBeforeSpawn:
		return q.Method == "dispatch" && v.AfterStatusSHA256 == "" && v.ClosureSHA256 == ""
	}
	return false
}

// Exact leaf certificate trust, not system CAs, SNI, or a trust-on-first-use
// identity. The pinned Ed25519 leaf must explicitly allow the expected role.
func bridgeTargetVerifyPeer(pin string, usage x509.ExtKeyUsage) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if !bridgeCanonicalSHA256(pin) || len(cs.PeerCertificates) != 1 {
			return ErrBridgeTargetExchange
		}
		c := cs.PeerCertificates[0]
		now := time.Now()
		if c.PublicKeyAlgorithm != x509.Ed25519 || c.IsCA || c.KeyUsage&x509.KeyUsageDigitalSignature == 0 ||
			now.Before(c.NotBefore) || !now.Before(c.NotAfter) || bridgeWitnessDigest(c.Raw) != pin {
			return ErrBridgeTargetExchange
		}
		for _, u := range c.ExtKeyUsage {
			if u == usage {
				return nil
			}
		}
		return ErrBridgeTargetExchange
	}
}

// The installed owner verifies separate role keys from actual public
// materials. The remote client DER pin is not a public key: compare its
// presented public key only after the exact leaf and TLS role verify.
func bridgeTargetOwnerKeyRoles(identity tls.Certificate, witness, approval ed25519.PublicKey, clientPin string) (func(tls.ConnectionState) error, error) {
	if len(identity.Certificate) != 1 || len(witness) != ed25519.PublicKeySize ||
		len(approval) != ed25519.PublicKeySize || bytes.Equal(witness, approval) ||
		bytes.Equal(approval, make([]byte, ed25519.PublicKeySize)) || !bridgeCanonicalSHA256(clientPin) {
		return nil, ErrBridgeTargetExchange
	}
	leaf, err := x509.ParseCertificate(identity.Certificate[0])
	if err != nil {
		return nil, ErrBridgeTargetExchange
	}
	server, ok := leaf.PublicKey.(ed25519.PublicKey)
	if !ok || bytes.Equal(server, witness) || bytes.Equal(server, approval) {
		return nil, ErrBridgeTargetExchange
	}
	witness, approval = bytes.Clone(witness), bytes.Clone(approval)
	verify := bridgeTargetVerifyPeer(clientPin, x509.ExtKeyUsageClientAuth)
	return func(cs tls.ConnectionState) error {
		if err := verify(cs); err != nil {
			return err
		}
		client, ok := cs.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
		if !ok || bytes.Equal(client, server) || bytes.Equal(client, witness) || bytes.Equal(client, approval) {
			return ErrBridgeTargetExchange
		}
		return nil
	}, nil
}

func bridgeTargetRead(r io.Reader, v any) error {
	var header [4]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return ErrBridgeTargetExchange
	}
	n := binary.BigEndian.Uint32(header[:])
	if n == 0 || n > bridgeTargetFrameMax {
		return ErrBridgeTargetExchange
	}
	raw := make([]byte, n)
	if _, err := io.ReadFull(r, raw); err != nil || json.Unmarshal(raw, v) != nil {
		return ErrBridgeTargetExchange
	}
	canonical, err := json.Marshal(v)
	if err != nil || !bytes.Equal(raw, canonical) {
		return ErrBridgeTargetExchange
	}
	return nil
}

func bridgeTargetWrite(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil || len(raw) == 0 || len(raw) > bridgeTargetFrameMax {
		return ErrBridgeTargetExchange
	}
	frame := make([]byte, 4+len(raw))
	binary.BigEndian.PutUint32(frame[:4], uint32(len(raw)))
	copy(frame[4:], raw)
	n, err := w.Write(frame)
	if err != nil || n != len(frame) {
		return ErrBridgeTargetExchange
	}
	return nil
}

// ExchangeBridgeTarget opens one mutually authenticated TLS 1.3 connection
// per request. Any error for a journaled dispatch is possible effect, never
// permission to repeat it. Receipt is the only lost-response lookup.
func ExchangeBridgeTarget(ctx context.Context, address string, identity tls.Certificate, pin string, req BridgeTargetRequest) (BridgeTargetResponse, error) {
	if ctx == nil || !req.valid() || !bridgeCanonicalSHA256(pin) || len(identity.Certificate) != 1 {
		return BridgeTargetResponse{}, ErrBridgeTargetExchange
	}
	ctx, cancel := context.WithTimeout(ctx, bridgeTargetExchangeMax)
	defer cancel()
	// Built-in CA/name validation is replaced, never skipped: VerifyConnection
	// requires the exact commissioned DER leaf plus role and validity.
	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity}, InsecureSkipVerify: true,
		VerifyConnection: bridgeTargetVerifyPeer(pin, x509.ExtKeyUsageServerAuth), SessionTicketsDisabled: true}
	d := tls.Dialer{Config: config}
	conn, err := d.DialContext(ctx, "tcp", address)
	if err != nil {
		return BridgeTargetResponse{}, ErrBridgeTargetExchange
	}
	defer conn.Close()
	deadline, _ := ctx.Deadline()
	if conn.SetDeadline(deadline) != nil {
		return BridgeTargetResponse{}, ErrBridgeTargetExchange
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var result BridgeTargetResponse
	if bridgeTargetWrite(conn, req) != nil || bridgeTargetRead(conn, &result) != nil || !result.validFor(req) || ctx.Err() != nil {
		return BridgeTargetResponse{}, ErrBridgeTargetExchange
	}
	return result, nil
}

// BridgeTargetOwnerConfig is root-owned commissioning data. Neither a wire
// request nor the gateway chooses a filesystem path, pin, target, or command.
type BridgeTargetOwnerConfig struct {
	Listen                  string
	ClientCertificateSHA256 string
	CertificateFile         string
	CertificateKeyFile      string
	WitnessPolicy           BridgePrerequisiteWitnessPolicy
	WitnessKeyFile          string
	ApplyPolicy             BridgePrerequisiteApplyPolicy
	InputSHA256             string
	InputFile               string
	ArchiveFile             string
	DependencyArchives      []BridgeDependencyArchivePin
	ConfinedEffectsFile     string
	ConfinedEffectsSHA256   string
	WitnessManifestFile     string
	WitnessArtifactFile     string
	InstallerManifestFile   string
	InstallerArtifactFile   string
}

type bridgeTargetOwner struct {
	config                            BridgeTargetOwnerConfig
	inputRaw                          []byte
	witnessManifest, witnessImage     []byte
	installerManifest, installerImage []byte
}

func (o bridgeTargetOwner) review(q BridgePrerequisiteWitnessChallenge, now time.Time) (BridgeDependencyReview, bool) {
	a, w := o.config.ApplyPolicy, o.config.WitnessPolicy
	t := a.LocalTarget
	key, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || !t.Valid() || !w.accepts(q, now) || q.MachineIDSHA256 != a.MachineIDSHA256 || q.Host.Target != (bridgePlanTarget{ID: a.TargetID, Address: t.Address, Port: t.Port, AdminUser: t.User, HostKeyFingerprint: ssh.FingerprintSHA256(key), AdminKeyFingerprint: t.AdminFingerprint}) {
		return BridgeDependencyReview{}, false
	}
	input, err := DecodeVerifiedBridgeDependencyInput(o.inputRaw, o.config.InputSHA256, now)
	if err != nil || q.InputSHA256 != input.DocumentSHA256() || q.ArchiveSHA256 != input.Package().SHA256 {
		return BridgeDependencyReview{}, false
	}
	ceiling, ok := t.bridgeDependencyReviewExpiry(a.TargetID, input, q.ObservedAt)
	if !ok || q.ExpiresAt.After(ceiling) || !bridgeReviewTimeWithin(now, q.ObservedAt, q.ExpiresAt) {
		return BridgeDependencyReview{}, false
	}
	return BridgeDependencyReview{host: q.Host, input: input, start: q.ObservedAt, expiry: q.ExpiresAt}, true
}

func (o bridgeTargetOwner) handle(ctx context.Context, req BridgeTargetRequest) BridgeTargetResponse {
	out := BridgeTargetResponse{Protocol: req.Protocol, Method: req.Method, Status: "withheld"}
	s := o.config.ApplyPolicy
	if req.Method == "receipt" {
		r, _ := ReadBridgePrerequisiteInstallResult(ctx, s, *req.Approval)
		if r.State != "" {
			out.Status, out.Result = "ok", &r
			if !out.validFor(req) {
				out.Status, out.Result = "withheld", nil
			}
		}
		return out
	}
	if req.Method == "dispatch" {
		// A reconstruction failure could occur on replay after an earlier spent
		// attempt, so the transport cannot claim a definitive refusal here.
		out.Status = "ok"
		statement := req.Approval.Statement
		out.Result = &BridgePrerequisiteApplyResult{State: BridgeApplyPossibleEffectHold, AttemptSHA256: statement.AttemptSHA256, PlanSHA256: statement.PlanSHA256}
	}
	review, ok := o.review(*req.Challenge, time.Now())
	if !ok {
		return out
	}
	p := o.config.WitnessPolicy
	if req.Method == "produce" {
		w, err := ProduceBridgePrerequisiteWitness(ctx, *req.Challenge, p, o.witnessManifest, o.witnessImage)
		if err == nil {
			out.Status, out.Witness = "ok", w
		}
		return out
	}
	trust := BridgePrerequisiteWorkerTrust{PublicKey: p.Signer.Public().(ed25519.PublicKey), MachineIDSHA256: p.MachineIDSHA256, WorkerSourceCommit: p.WorkerSourceCommit, WorkerArtifactSHA256: p.WorkerArtifactSHA256, WorkerIsolationSHA256: p.WorkerIsolationSHA256, ExpiresAt: p.ExpiresAt}
	evidence, err := VerifyBridgePrerequisiteEvidence(ctx, review, o.config.ArchiveFile, req.Witness, trust)
	if err != nil {
		return out
	}
	plan, err := evidence.FreezePlan(s.LocalTarget, time.Now())
	if err != nil {
		return out
	}
	r, _ := DispatchBridgePrerequisiteInstall(ctx, evidence, plan, *req.Approval, s, o.installerManifest, o.installerImage, o.config.ArchiveFile)
	if r.State == BridgeApplyVerifiedFiniteClosure {
		out.Result = &r
		if !out.validFor(req) {
			out.Result = &BridgePrerequisiteApplyResult{State: BridgeApplyPossibleEffectHold, AttemptSHA256: req.Approval.Statement.AttemptSHA256, PlanSHA256: req.Approval.Statement.PlanSHA256}
		}
	}
	return out
}

// RunBridgeTargetOwner serves one request at a time in a dedicated root owner.
// Closed connections never cancel already-dispatched physical work or reset
// the custody latch; the original attempt is reconciled via receipt only.
func RunBridgeTargetOwner(ctx context.Context, configPath string) error {
	if ctx == nil || os.Geteuid() != 0 {
		return ErrBridgeTargetExchange
	}
	raw, ok := rootBridgeWitnessFile(configPath, bridgeTargetFrameMax)
	var c BridgeTargetOwnerConfig
	if !ok || !uniqueBridgeInputJSONFields(raw) {
		return ErrBridgeTargetExchange
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF || len(c.WitnessPolicy.Signer) != 0 || !bridgeCanonicalSHA256(c.ClientCertificateSHA256) || !c.ApplyPolicy.LocalTarget.Valid() ||
		c.ApplyPolicy.TargetID != c.WitnessPolicy.TargetID || !bridgeCanonicalSHA256(c.ApplyPolicy.MachineIDSHA256) ||
		c.ApplyPolicy.MachineIDSHA256 != c.WitnessPolicy.MachineIDSHA256 ||
		len(c.ApplyPolicy.ApprovalKey) != ed25519.PublicKeySize {
		return ErrBridgeTargetExchange
	}
	host, port, err := net.SplitHostPort(c.Listen)
	portNumber, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || net.ParseIP(host) == nil || net.ParseIP(host).IsUnspecified() || portErr != nil || portNumber == 0 {
		return ErrBridgeTargetExchange
	}
	load := func(path string, max int64) []byte {
		raw, ok := rootBridgeWitnessFile(path, max)
		if !ok {
			return nil
		}
		return raw
	}
	cert := load(c.CertificateFile, 8192)
	priv := bridgeTargetLoadSecret(c.CertificateKeyFile, 8192)
	witness := bridgeTargetLoadSecret(c.WitnessKeyFile, ed25519.PrivateKeySize)
	if len(witness) != ed25519.PrivateKeySize || !bytes.Equal(ed25519.NewKeyFromSeed(witness[:ed25519.SeedSize]), witness) {
		return ErrBridgeTargetExchange
	}
	c.WitnessPolicy.Signer = ed25519.PrivateKey(witness)
	identity, err := tls.X509KeyPair(cert, priv)
	clear(priv)
	if err != nil {
		return ErrBridgeTargetExchange
	}
	verifyClient, err := bridgeTargetOwnerKeyRoles(identity, c.WitnessPolicy.Signer.Public().(ed25519.PublicKey), c.ApplyPolicy.ApprovalKey, c.ClientCertificateSHA256)
	if err != nil {
		return err
	}
	if c.ConfinedEffectsFile != "" || c.ConfinedEffectsSHA256 != "" {
		if c.ConfinedEffectsFile == "" || !bridgeCanonicalSHA256(c.ConfinedEffectsSHA256) {
			return ErrBridgeTargetExchange
		}
		manifestRaw := load(c.ConfinedEffectsFile, bridgeConfinedManifestMaxBytes)
		manifest, err := DecodeBridgeConfinedEffectManifest(manifestRaw, c.ConfinedEffectsSHA256)
		if err != nil {
			return ErrBridgeTargetExchange
		}
		c.ApplyPolicy.ConfinedManifest = manifest
	}
	if len(c.DependencyArchives) > 16 {
		return ErrBridgeTargetExchange
	}
	for _, dep := range c.DependencyArchives {
		if dep.Package == "" || dep.Architecture != "amd64" || dep.Version == "" || !bridgeCanonicalSHA256(dep.SHA256) {
			return ErrBridgeTargetExchange
		}
		depRaw := load(dep.ArchiveFile, bridgeDebMaxArchiveBytes)
		if len(depRaw) == 0 || bridgeWitnessDigest(depRaw) != dep.SHA256 {
			return ErrBridgeTargetExchange
		}
		c.ApplyPolicy.DependencyArchives = append(c.ApplyPolicy.DependencyArchives, BoundedBridgePackageArchive{
			Package: dep.Package, Architecture: dep.Architecture, Version: dep.Version,
			ArchiveSHA256: dep.SHA256, ArchiveBytes: depRaw,
		})
	}
	o := bridgeTargetOwner{config: c, inputRaw: load(c.InputFile, verifiedBridgeInputMaxBytes),
		witnessManifest: load(c.WitnessManifestFile, bridgeDPKGWorkerArtifactManifestMax), witnessImage: load(c.WitnessArtifactFile, bridgeDPKGWorkerArtifactMax),
		installerManifest: load(c.InstallerManifestFile, bridgeDPKGWorkerArtifactManifestMax), installerImage: load(c.InstallerArtifactFile, bridgeDPKGWorkerArtifactMax)}
	if _, err := DecodeVerifiedBridgeDependencyInput(o.inputRaw, c.InputSHA256, time.Now()); err != nil {
		return ErrBridgeTargetExchange
	}
	if _, err := bridgeVerifyInstallArtifact(c.ApplyPolicy, o.installerManifest, o.installerImage); err != nil {
		return ErrBridgeTargetExchange
	}
	journal, err := bridgeOpenInstallJournal(c.ApplyPolicy)
	if err != nil {
		return ErrBridgeTargetExchange
	}
	defer journal.Close()
	if unix.Flock(int(journal.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil {
		return ErrBridgeTargetExchange
	}
	listener, err := tls.Listen("tcp", c.Listen, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{identity}, ClientAuth: tls.RequireAnyClientCert,
		VerifyConnection: verifyClient, SessionTicketsDisabled: true})
	if err != nil {
		return ErrBridgeTargetExchange
	}
	defer listener.Close()
	stop := context.AfterFunc(ctx, func() { _ = listener.Close() })
	defer stop()
	return bridgeTargetServe(ctx, listener, o.handle)
}

func bridgeTargetServe(ctx context.Context, listener net.Listener, handle func(context.Context, BridgeTargetRequest) BridgeTargetResponse) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return ErrBridgeTargetExchange
		}
		func() {
			defer conn.Close()
			f := conn.(*tls.Conn)
			ioDeadline := time.Now().Add(5 * time.Second)
			if f.SetDeadline(ioDeadline) != nil || f.HandshakeContext(ctx) != nil {
				return
			}
			var req BridgeTargetRequest
			if bridgeTargetRead(f, &req) != nil || !req.valid() || ctx.Err() != nil {
				return
			}
			scope, cancel := context.WithTimeout(ctx, bridgeTargetExchangeMax-6*time.Second)
			defer cancel()
			result := handle(scope, req)
			if f.SetWriteDeadline(time.Now().Add(time.Second)) == nil {
				_ = bridgeTargetWrite(f, result)
			}
		}()
	}
}

func bridgeTargetLoadSecret(path string, max int64) []byte {
	if !bridgeWitnessProtectedDirectory(filepath.Dir(path), 0) {
		return nil
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil
	}
	f := os.NewFile(uintptr(fd), "bridge-target-secret")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Uid != 0 || before.Mode&unix.S_IFMT != unix.S_IFREG || before.Mode&0077 != 0 || before.Nlink != 1 || before.Size <= 0 || before.Size > max {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(raw)) != before.Size || unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size || before.Ctim != after.Ctim || before.Mtim != after.Mtim {
		clear(raw)
		return nil
	}
	return raw
}
