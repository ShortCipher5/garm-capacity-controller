package enrolledmonitoring

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"time"
)

const (
	ExistingHostCommissioningVersion         = 1
	ExistingHostCommissioningSignatureDomain = "garm-tier2-existing-host-monitor-commissioning/v1\x00"
)

// ExistingHostCommissioningScope binds an existing or partially configured
// host's independently verified machine, boot, Incus daemon/project, active
// disabled connected enrollment and separate observer/timestamp keys without
// requiring prepared-image lineage (no instance ID or host-provision receipt).
// It is detached evidence only: live daemon identity, current enrollment and
// restricted monitor inventory must still be re-verified before adoption.
type ExistingHostCommissioningScope struct {
	PressureEnvelopeSHA256 string `json:"pressure_envelope_sha256"`
	RosterSHA256           string `json:"roster_sha256"`
	ObserverConfigSHA256   string `json:"observer_config_sha256"`
	SiteEpoch              uint64 `json:"site_epoch"`

	SetupTargetID          string `json:"setup_target_id"`
	SetupTargetSHA256      string `json:"setup_target_sha256"`
	SetupSSHHostSPKISHA256 string `json:"setup_ssh_host_spki_sha256"`
	MachineIDSHA256        string `json:"machine_id_sha256"`
	BootID                 string `json:"boot_id"`

	ConnectedEnrollmentID string     `json:"connected_enrollment_id"`
	ConnectorProfile      string     `json:"connector_profile"`
	ConnectorProject      string     `json:"connector_project"`
	Enrollment            Enrollment `json:"enrollment"`
	Observer              Observer   `json:"observer"`

	TimestampServerSPKISHA256   string `json:"timestamp_server_spki_sha256"`
	TimestampClientSPKISHA256   string `json:"timestamp_client_spki_sha256"`
	TimestampClientCASPKISHA256 string `json:"timestamp_client_ca_spki_sha256"`
}

type ExistingHostCommissioningAuthorization struct {
	Version       int   `json:"version"`
	NotBeforeUnix int64 `json:"not_before_unix"`
	ExpiresUnix   int64 `json:"expires_unix"`
	ExistingHostCommissioningScope
}

type ExistingHostCommissioningEnvelope struct {
	Authorization ExistingHostCommissioningAuthorization `json:"authorization"`
	Signature     []byte                                 `json:"signature"`
}

type ExistingHostCommissioningEvidence struct {
	Scope              ExistingHostCommissioningScope
	NotBefore, Expires time.Time
}

// VerifyExistingHostCommissioning checks the exact independently pinned,
// canonical existing-host receipt under its own signature domain. A prepared
// image receipt cannot be replayed here, nor can an existing-host receipt be
// replayed as prepared-image lineage.
func VerifyExistingHostCommissioning(raw []byte, trust Tier2CommissioningTrust, now time.Time) (ExistingHostCommissioningEvidence, error) {
	var empty ExistingHostCommissioningEvidence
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
	var envelope ExistingHostCommissioningEnvelope
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&envelope) != nil || len(envelope.Signature) != ed25519.SignatureSize {
		return empty, ErrUnavailable
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(raw, canonical) {
		return empty, ErrUnavailable
	}
	a := envelope.Authorization
	s := a.ExistingHostCommissioningScope
	if a.Version != ExistingHostCommissioningVersion || a.NotBeforeUnix <= 0 || a.ExpiresUnix <= a.NotBeforeUnix ||
		a.ExpiresUnix-a.NotBeforeUnix > tier2CommissioningMaxSeconds ||
		now.Before(time.Unix(a.NotBeforeUnix, 0)) || !now.Before(time.Unix(a.ExpiresUnix, 0)) ||
		s.PressureEnvelopeSHA256 != trust.PressureEnvelopeSHA256 || s.RosterSHA256 != trust.RosterSHA256 ||
		s.ObserverConfigSHA256 != trust.ObserverConfigSHA256 || s.SiteEpoch != trust.SiteEpoch ||
		!s.valid(trust.Publisher) {
		return empty, ErrUnavailable
	}
	payload, err := json.Marshal(a)
	if err != nil || !ed25519.Verify(trust.Publisher, append([]byte(ExistingHostCommissioningSignatureDomain), payload...), envelope.Signature) {
		return empty, ErrUnavailable
	}
	return ExistingHostCommissioningEvidence{Scope: s, NotBefore: time.Unix(a.NotBeforeUnix, 0).UTC(),
		Expires: time.Unix(a.ExpiresUnix, 0).UTC()}, nil
}

func (s ExistingHostCommissioningScope) valid(publisher ed25519.PublicKey) bool {
	if !tier2CommissioningLocator.MatchString(s.SetupTargetID) || !tier2CommissioningLocator.MatchString(s.ConnectorProfile) ||
		!locator.MatchString(s.ConnectorProject) || !digest(s.SetupTargetSHA256) || !digest(s.MachineIDSHA256) ||
		!bootID.MatchString(s.BootID) || s.BootID == "00000000-0000-0000-0000-000000000000" || s.Observer.BootID != s.BootID ||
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
