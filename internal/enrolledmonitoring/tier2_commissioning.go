package enrolledmonitoring

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"time"
)

const (
	Tier2CommissioningVersion         = 1
	Tier2CommissioningSignatureDomain = "garm-tier2-held-monitor-commissioning/v1\x00"
	tier2CommissioningMaxBytes        = 8192
	tier2CommissioningMaxSeconds      = int64(24 * 60 * 60)
)

// Tier2CommissioningTrust is independent startup trust, never drawn from an
// envelope or request. Both consumers must maintain an independently
// selected current receipt as well as the current pressure deployment pins.
type Tier2CommissioningTrust struct {
	ReceiptSHA256, PressureEnvelopeSHA256, RosterSHA256, ObserverConfigSHA256 string
	SiteEpoch                                                                 uint64
	Publisher                                                                 ed25519.PublicKey
}

// Tier2CommissioningScope is detached immutable agreement evidence only. It
// does not establish that a host or listener is live, that an enrollment or
// review is current, or that a monitor read/change is authorized.
type Tier2CommissioningScope struct {
	PressureEnvelopeSHA256 string `json:"pressure_envelope_sha256"`
	RosterSHA256           string `json:"roster_sha256"`
	ObserverConfigSHA256   string `json:"observer_config_sha256"`
	SiteEpoch              uint64 `json:"site_epoch"`

	SetupTargetID     string `json:"setup_target_id"`
	SetupTargetSHA256 string `json:"setup_target_sha256"`
	// Hash the Ed25519 SSH host public key's canonical DER SPKI, not SSH wire bytes.
	SetupSSHHostSPKISHA256 string `json:"setup_ssh_host_spki_sha256"`
	InstanceID             string `json:"instance_id"`
	HostProvisionSHA256    string `json:"host_provision_sha256"`
	MachineIDSHA256        string `json:"machine_id_sha256"`

	ConnectedEnrollmentID string     `json:"connected_enrollment_id"`
	ConnectorProfile      string     `json:"connector_profile"`
	ConnectorProject      string     `json:"connector_project"`
	Enrollment            Enrollment `json:"enrollment"`
	Observer              Observer   `json:"observer"`

	TimestampServerSPKISHA256   string `json:"timestamp_server_spki_sha256"`
	TimestampClientSPKISHA256   string `json:"timestamp_client_spki_sha256"`
	TimestampClientCASPKISHA256 string `json:"timestamp_client_ca_spki_sha256"`
}

// Tier2CommissioningAuthorization gives offline issuance tools the canonical
// Go shape to encode. Nested Enrollment and Observer use their existing Go
// JSON field names. There is deliberately no portable review generation or
// access token. The receiver must still use the current live review.
type Tier2CommissioningAuthorization struct {
	Version       int   `json:"version"`
	NotBeforeUnix int64 `json:"not_before_unix"`
	ExpiresUnix   int64 `json:"expires_unix"`
	Tier2CommissioningScope
}

type Tier2CommissioningEnvelope struct {
	Authorization Tier2CommissioningAuthorization `json:"authorization"`
	Signature     []byte                          `json:"signature"`
}

// Tier2CommissioningEvidence contains only verified by-value evidence and its
// signed validity window. A valid receipt is not a renewal or a live lease.
type Tier2CommissioningEvidence struct {
	Scope              Tier2CommissioningScope
	NotBefore, Expires time.Time
}

var tier2CommissioningLocator = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// VerifyTier2Commissioning checks the exact independently pinned, canonical
// receipt and the independently selected current pressure deployment. Startup
// must then match this evidence against independently measured setup and
// connected identities and live authority; do not authorize based on this
// function succeeding alone.
func VerifyTier2Commissioning(raw []byte, trust Tier2CommissioningTrust, now time.Time) (Tier2CommissioningEvidence, error) {
	var empty Tier2CommissioningEvidence
	if len(raw) == 0 || len(raw) > tier2CommissioningMaxBytes || now.IsZero() {
		return empty, ErrUnavailable
	}
	hash := sha256.Sum256(raw)
	if !digest(trust.ReceiptSHA256) || hex.EncodeToString(hash[:]) != trust.ReceiptSHA256 ||
		!digest(trust.PressureEnvelopeSHA256) || !digest(trust.RosterSHA256) ||
		!digest(trust.ObserverConfigSHA256) || trust.SiteEpoch == 0 ||
		len(trust.Publisher) != ed25519.PublicKeySize || bytes.Equal(trust.Publisher, make([]byte, ed25519.PublicKeySize)) {
		return empty, ErrUnavailable
	}
	var envelope Tier2CommissioningEnvelope
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&envelope) != nil || len(envelope.Signature) != ed25519.SignatureSize {
		return empty, ErrUnavailable
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		// Reject aliases, duplicate/unknown fields, omitted fields, alternate
		// encodings and multiple values, not merely their parsed projections.
		return empty, ErrUnavailable
	}
	a := envelope.Authorization
	s := a.Tier2CommissioningScope
	if a.Version != Tier2CommissioningVersion || a.NotBeforeUnix <= 0 || a.ExpiresUnix <= a.NotBeforeUnix ||
		a.ExpiresUnix-a.NotBeforeUnix > tier2CommissioningMaxSeconds ||
		now.Before(time.Unix(a.NotBeforeUnix, 0)) || !now.Before(time.Unix(a.ExpiresUnix, 0)) ||
		s.PressureEnvelopeSHA256 != trust.PressureEnvelopeSHA256 || s.RosterSHA256 != trust.RosterSHA256 ||
		s.ObserverConfigSHA256 != trust.ObserverConfigSHA256 || s.SiteEpoch != trust.SiteEpoch ||
		!s.valid(trust.Publisher) {
		return empty, ErrUnavailable
	}
	payload, err := json.Marshal(a)
	if err != nil || !ed25519.Verify(trust.Publisher, append([]byte(Tier2CommissioningSignatureDomain), payload...), envelope.Signature) {
		return empty, ErrUnavailable
	}
	return Tier2CommissioningEvidence{Scope: s, NotBefore: time.Unix(a.NotBeforeUnix, 0).UTC(),
		Expires: time.Unix(a.ExpiresUnix, 0).UTC()}, nil
}

func (s Tier2CommissioningScope) valid(publisher ed25519.PublicKey) bool {
	if !tier2CommissioningLocator.MatchString(s.SetupTargetID) || !tier2CommissioningLocator.MatchString(s.InstanceID) ||
		!tier2CommissioningLocator.MatchString(s.ConnectorProfile) || !locator.MatchString(s.ConnectorProject) ||
		!digest(s.SetupTargetSHA256) || !digest(s.HostProvisionSHA256) || !digest(s.MachineIDSHA256) ||
		!digest(s.ConnectedEnrollmentID) || !validEnrollment(s.Enrollment) || !validPressureObserver(s.Observer, s.Enrollment) {
		return false
	}
	der, err := x509.MarshalPKIXPublicKey(publisher)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(der)
	seen := map[string]bool{hex.EncodeToString(sum[:]): true}
	for _, key := range []string{s.SetupSSHHostSPKISHA256, s.Enrollment.DaemonSPKISHA256, s.Enrollment.IncusClientSPKISHA256,
		s.Observer.ServerSPKISHA256, s.Observer.ClientSPKISHA256, s.TimestampServerSPKISHA256,
		s.TimestampClientSPKISHA256, s.TimestampClientCASPKISHA256} {
		if !digest(key) || seen[key] {
			return false
		}
		seen[key] = true
	}
	return true
}
