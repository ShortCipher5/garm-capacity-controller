package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const (
	PreparedConfiguredHelperPath = "/usr/local/libexec/garm-prepared-configured-v1"
	PreparedConfiguredPrincipal  = "garm-prepared-diagnostic"
	preparedHelperSHA256         = "aa20a8cdbd942e8658b5c7688d3d4e202a7b1b1a5191e1e80ebc3830d5385379"
	preparedManifestSHA256       = "ae457456eb1310c252830ee2a324f5aec56b043a3e0e3e9185a26668d2210124"
	preparedCommissioningTTL     = 2 * time.Minute
	preparedCommissioningSchema  = "garm-tier2-prepared-configured-commissioning/v1"
	preparedObservationDomain    = "garm-tier2-prepared-installed-observation/v1\x00"
	preparedApprovalDomain       = "garm-tier2-prepared-restricted-execution-approval/v1\x00"
)

// PreparedConfiguredCommissioningPins are protected controller inputs. The
// installed observer and operator approver are independent and neither is a
// key carried by the target, its manifest, or the SSH request.
type PreparedConfiguredCommissioningPins struct {
	TargetID                string
	ProfileID               string
	SetupDigest             string
	BaselineSHA256          string
	RetainedLeafSHA256      string
	InterpreterSHA256       string
	RootCustodySHA256       string
	ExecutionEnvelopeSHA256 string
	InstalledObserver       ed25519.PublicKey
	OperatorApprover        ed25519.PublicKey
}

// PreparedConfiguredInstalledScope binds an external observation of installed
// bytes and the actual execution boundary, not successful package creation.
// The two digest pins refer to the reviewed, canonical protected path/custody
// evidence and clean fixed-helper-only restricted principal envelope.
type PreparedConfiguredInstalledScope struct {
	TargetID                string `json:"target_id"`
	ProfileID               string `json:"profile_id"`
	SetupDigest             string `json:"verified_setup_digest"`
	HostAddress             string `json:"ssh_address"`
	HostPort                uint16 `json:"ssh_port"`
	HostKey                 string `json:"ssh_host_key_fingerprint"`
	Principal               string `json:"ssh_restricted_principal"`
	PrincipalKey            string `json:"ssh_restricted_key_fingerprint"`
	BaselineSHA256          string `json:"clean_baseline_sha256"`
	MachineSHA256           string `json:"machine_id_sha256"`
	ProvisionSHA256         string `json:"host_provision_sha256"`
	BootID                  string `json:"boot_id"`
	Listener                string `json:"incus_listener"`
	LeafSHA256              string `json:"retained_incus_leaf_sha256"`
	ServerVersion           string `json:"incus_server_version"`
	HelperPath              string `json:"installed_helper_path"`
	HelperSHA256            string `json:"installed_helper_sha256"`
	ManifestSHA256          string `json:"prepared_helper_manifest_sha256"`
	HelperUID               uint32 `json:"installed_helper_uid"`
	HelperGID               uint32 `json:"installed_helper_gid"`
	HelperMode              string `json:"installed_helper_mode"`
	InterpreterEntry        string `json:"interpreter_entry_path"`
	InterpreterRealPath     string `json:"interpreter_resolved_path"`
	InterpreterSHA256       string `json:"installed_interpreter_sha256"`
	RootCustodySHA256       string `json:"protected_root_custody_sha256"`
	ExecutionEnvelopeSHA256 string `json:"clean_execution_envelope_sha256"`
}

// The external installed observer signs the observation domain followed by
// the exact canonical statement JSON. The operator approver signs its
// separate domain, the same statement, a zero separator and the raw observer
// signature. A JSON object with either key bundled is not a valid envelope.
// This format makes no claim that an issuer or commissioned launcher exists.
type preparedConfiguredCommissioningStatement struct {
	Schema     string                           `json:"schema"`
	ObservedAt time.Time                        `json:"observed_at"`
	ExpiresAt  time.Time                        `json:"expires_at"`
	Scope      PreparedConfiguredInstalledScope `json:"scope"`
}

type preparedConfiguredCommissioningEnvelope struct {
	Statement            preparedConfiguredCommissioningStatement `json:"statement"`
	ObservationSignature string                                   `json:"installed_observer_signature"`
	ApprovalSignature    string                                   `json:"operator_approver_signature"`
}

// PreparedConfiguredCommissioningSource is deliberately unmounted. It can
// validate actual evidence from an external protected commissioning provider
// once one exists. Callers cannot fabricate a positive result from a manifest
// or a bool; each cutoff parses and checks the two pinned signatures.
type PreparedConfiguredCommissioningSource struct {
	pins PreparedConfiguredCommissioningPins
	read func(context.Context) ([]byte, error)
}

func NewPreparedConfiguredCommissioningSource(pins PreparedConfiguredCommissioningPins, read func(context.Context) ([]byte, error)) (*PreparedConfiguredCommissioningSource, error) {
	if read == nil || !preparedCommissionSubject.MatchString(pins.TargetID) || !preparedCommissionSubject.MatchString(pins.ProfileID) ||
		len(pins.InstalledObserver) != ed25519.PublicKeySize || len(pins.OperatorApprover) != ed25519.PublicKeySize ||
		bytes.Equal(pins.InstalledObserver, pins.OperatorApprover) || bytes.Equal(pins.InstalledObserver, make([]byte, ed25519.PublicKeySize)) ||
		bytes.Equal(pins.OperatorApprover, make([]byte, ed25519.PublicKeySize)) ||
		!bridgeCanonicalSHA256(pins.SetupDigest) || !bridgeCanonicalSHA256(pins.BaselineSHA256) ||
		!bridgeCanonicalSHA256(pins.RetainedLeafSHA256) || !bridgeCanonicalSHA256(pins.InterpreterSHA256) ||
		!bridgeCanonicalSHA256(pins.RootCustodySHA256) || !bridgeCanonicalSHA256(pins.ExecutionEnvelopeSHA256) ||
		pins.RootCustodySHA256 == pins.ExecutionEnvelopeSHA256 {
		return nil, Err
	}
	pins.InstalledObserver = bytes.Clone(pins.InstalledObserver)
	pins.OperatorApprover = bytes.Clone(pins.OperatorApprover)
	return &PreparedConfiguredCommissioningSource{pins: pins, read: read}, nil
}

var preparedCommissionSubject = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func preparedDataDigest(raw []byte) string {
	d := sha256.Sum256(raw)
	return hex.EncodeToString(d[:])
}

func (s *PreparedConfiguredCommissioningSource) expectedScope(target Target, key ssh.Signer, baseline CleanBaseline, pin PreparedConfiguredPin) (PreparedConfiguredInstalledScope, error) {
	if s == nil || s.read == nil || key == nil || key.PublicKey().Type() != ssh.KeyAlgoED25519 || target.User == PreparedConfiguredPrincipal ||
		target.Bootstrap == nil || target.Bootstrap.Listen != pin.Listen || !pin.valid() {
		return PreparedConfiguredInstalledScope{}, Err
	}
	host, err := hostbootstrap.PublicKey(target.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 {
		return PreparedConfiguredInstalledScope{}, Err
	}
	hostFP, principalFP := ssh.FingerprintSHA256(host), ssh.FingerprintSHA256(key.PublicKey())
	if hostFP == principalFP || target.AdminFingerprint == principalFP {
		return PreparedConfiguredInstalledScope{}, Err
	}
	for _, public := range []ed25519.PublicKey{s.pins.InstalledObserver, s.pins.OperatorApprover} {
		role, err := ssh.NewPublicKey(public)
		if err != nil {
			return PreparedConfiguredInstalledScope{}, Err
		}
		fp := ssh.FingerprintSHA256(role)
		if fp == hostFP || fp == principalFP || fp == target.AdminFingerprint {
			return PreparedConfiguredInstalledScope{}, Err
		}
	}
	rawBaseline, err := json.Marshal(baseline)
	if err != nil || preparedDataDigest(rawBaseline) != s.pins.BaselineSHA256 || pin.LeafSHA256 != s.pins.RetainedLeafSHA256 {
		return PreparedConfiguredInstalledScope{}, Err
	}
	return PreparedConfiguredInstalledScope{
		TargetID: s.pins.TargetID, ProfileID: s.pins.ProfileID, SetupDigest: s.pins.SetupDigest,
		HostAddress: target.Address, HostPort: target.Port, HostKey: hostFP,
		Principal: PreparedConfiguredPrincipal, PrincipalKey: principalFP,
		BaselineSHA256: preparedDataDigest(rawBaseline), MachineSHA256: baseline.MachineIDSHA256,
		ProvisionSHA256: baseline.HostProvisionSHA256, BootID: baseline.BootID,
		Listener: pin.Listen, LeafSHA256: pin.LeafSHA256, ServerVersion: pin.ServerVersion,
		HelperPath: PreparedConfiguredHelperPath, HelperSHA256: preparedHelperSHA256,
		ManifestSHA256: preparedManifestSHA256, HelperMode: "0500", HelperUID: 0, HelperGID: 0,
		InterpreterEntry: "/usr/bin/python3", InterpreterRealPath: "/usr/bin/python3.13",
		InterpreterSHA256: s.pins.InterpreterSHA256, RootCustodySHA256: s.pins.RootCustodySHA256,
		ExecutionEnvelopeSHA256: s.pins.ExecutionEnvelopeSHA256,
	}, nil
}

func decodePreparedSignature(encoded string) ([]byte, bool) {
	signature, err := base64.StdEncoding.Strict().DecodeString(encoded)
	return signature, err == nil && len(signature) == ed25519.SignatureSize && base64.StdEncoding.EncodeToString(signature) == encoded
}

func preparedObservationMessage(statement []byte) []byte {
	return append([]byte(preparedObservationDomain), statement...)
}

func preparedApprovalMessage(statement, observationSig []byte) []byte {
	message := append([]byte(preparedApprovalDomain), statement...)
	message = append(message, '\x00')
	return append(message, observationSig...)
}

type currentPreparedConfiguredCommissioning struct {
	evidenceSHA256 string
	expiresAt      time.Time
}

func (s *PreparedConfiguredCommissioningSource) current(ctx context.Context, expected PreparedConfiguredInstalledScope, now time.Time) (currentPreparedConfiguredCommissioning, error) {
	var none currentPreparedConfiguredCommissioning
	if s == nil || s.read == nil || ctx == nil || ctx.Err() != nil {
		return none, Err
	}
	raw, err := s.read(ctx)
	if err != nil || len(raw) < 2 || len(raw) > 16384 || ctx.Err() != nil {
		return none, Err
	}
	var envelope preparedConfiguredCommissioningEnvelope
	if json.Unmarshal(raw, &envelope) != nil || envelope.Statement.Scope != expected ||
		envelope.Statement.Schema != preparedCommissioningSchema {
		return none, Err
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return none, Err
	}
	statement := envelope.Statement
	// Exact UTC serialization and short current observation window. A new
	// valid receipt mid-operation is still a different authority, not a
	// substitute for the original reviewed execution.
	if !strings.HasSuffix(statement.ObservedAt.Format(time.RFC3339Nano), "Z") ||
		!strings.HasSuffix(statement.ExpiresAt.Format(time.RFC3339Nano), "Z") ||
		now.Before(statement.ObservedAt) || !now.Before(statement.ExpiresAt) ||
		statement.ExpiresAt.Sub(statement.ObservedAt) <= 0 || statement.ExpiresAt.Sub(statement.ObservedAt) > preparedCommissioningTTL ||
		!time.Now().Before(statement.ExpiresAt) {
		return none, Err
	}
	body, err := json.Marshal(statement)
	if err != nil {
		return none, Err
	}
	observer, obsOK := decodePreparedSignature(envelope.ObservationSignature)
	approver, approverOK := decodePreparedSignature(envelope.ApprovalSignature)
	if !obsOK || !approverOK || !ed25519.Verify(s.pins.InstalledObserver, preparedObservationMessage(body), observer) ||
		!ed25519.Verify(s.pins.OperatorApprover, preparedApprovalMessage(body, observer), approver) || ctx.Err() != nil {
		return none, Err
	}
	return currentPreparedConfiguredCommissioning{preparedDataDigest(raw), statement.ExpiresAt}, nil
}
