package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// incusSetupPreparedCommissioningConfig is an explicit, optional, default-off
// profile strictly separate from pristine v1 and from the inert legacy
// prepared_configured_diagnostics flag. It requires two independent Ed25519
// commissioning keys and a distinct restricted SSH credential alias.
type incusSetupPreparedCommissioningConfig struct {
	RecordFile                 string `json:"record_file"`
	InstalledObserverKeyFile   string `json:"installed_observer_key_file"`
	InstalledObserverKeySHA256 string `json:"installed_observer_key_sha256"`
	OperatorApproverKeyFile    string `json:"operator_approver_key_file"`
	OperatorApproverKeySHA256  string `json:"operator_approver_key_sha256"`
	InterpreterSHA256          string `json:"interpreter_sha256"`
	RootCustodySHA256          string `json:"root_custody_sha256"`
	ExecutionEnvelopeSHA256    string `json:"execution_envelope_sha256"`
	RestrictedCredentialAlias  string `json:"restricted_credential_alias"`
}

func (c incusSetupPreparedCommissioningConfig) files() preparedConfiguredCommissionFiles {
	return preparedConfiguredCommissionFiles{
		record:                 c.RecordFile,
		instObserverKey:        c.InstalledObserverKeyFile,
		instObserverSHA256:     c.InstalledObserverKeySHA256,
		operatorApproverKey:    c.OperatorApproverKeyFile,
		operatorApproverSHA256: c.OperatorApproverKeySHA256,
	}
}

// preparedConfiguredCommissionFiles is intentionally not a mounted config
// option. A future installed commissioner must supply these independently
// protected sources and pins. Do not provision keys, mint receipts or use the
// existing setup/admin SSH key to work around an unavailable authority.
type preparedConfiguredCommissionFiles struct {
	record                                      string
	instObserverKey, instObserverSHA256         string
	operatorApproverKey, operatorApproverSHA256 string
}

func preparedCommissionAbsolute(path string) bool {
	return len(path) <= 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path
}

func preparedCommissionPublicKey(file, digest string) (ed25519.PublicKey, error) {
	raw, err := securefiles.Read(file, ed25519.PublicKeySize)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, adminview.ErrConfiguration
	}
	actual := sha256.Sum256(raw)
	if hex.EncodeToString(actual[:]) != digest {
		return nil, adminview.ErrConfiguration
	}
	return ed25519.PublicKey(raw), nil
}

func (f preparedConfiguredCommissionFiles) loadKeys() (observer, approver ed25519.PublicKey, err error) {
	if !preparedCommissionAbsolute(f.record) || !preparedCommissionAbsolute(f.instObserverKey) ||
		!preparedCommissionAbsolute(f.operatorApproverKey) || f.record == f.instObserverKey ||
		f.record == f.operatorApproverKey || f.instObserverKey == f.operatorApproverKey {
		return nil, nil, adminview.ErrConfiguration
	}
	observer, err = preparedCommissionPublicKey(f.instObserverKey, f.instObserverSHA256)
	if err != nil {
		return nil, nil, err
	}
	approver, err = preparedCommissionPublicKey(f.operatorApproverKey, f.operatorApproverSHA256)
	if err != nil || bytes.Equal(observer, approver) {
		return nil, nil, adminview.ErrConfiguration
	}
	return observer, approver, nil
}

func (f preparedConfiguredCommissionFiles) readRecord(ctx context.Context, observer, approver ed25519.PublicKey) ([]byte, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, adminview.ErrConfiguration
	}
	// Key removal, mode change or pin drift also withdraws authority, even
	// while the current record still has time before its signed expiry.
	obs, op, err := f.loadKeys()
	if err != nil || !bytes.Equal(obs, observer) || !bytes.Equal(op, approver) {
		return nil, adminview.ErrConfiguration
	}
	raw, err := securefiles.Read(f.record, 16384)
	if err != nil || len(raw) == 0 || ctx.Err() != nil {
		return nil, adminview.ErrConfiguration
	}
	obs, op, err = f.loadKeys()
	if err != nil || !bytes.Equal(obs, observer) || !bytes.Equal(op, approver) || ctx.Err() != nil {
		return nil, adminview.ErrConfiguration
	}
	return raw, nil
}

// source emits only a verifier, not an installed approval. The separately
// commissioned observation is accepted only alongside the same durable
// journal, clean receipt and retained DER cutoff that fixes the expected
// wire scope. Both role public-key files contain exactly 32 raw Ed25519
// bytes. securefiles supplies the existing controller-private-file trust
// model; designated ancestors remain deployment-owned.
func (f preparedConfiguredCommissionFiles) source(pins incussetup.PreparedConfiguredCommissioningPins,
	o *preparedConfiguredObserver, expected preparedConfiguredScope,
) (*incussetup.PreparedConfiguredCommissioningSource, error) {
	if o == nil || o.current == nil || pins.TargetID != o.id || !preparedVerifiedAttempt(o.id, expected.attempt) ||
		pins.SetupDigest != expected.attempt.Digest || len(expected.der) == 0 || len(expected.der) > 8192 ||
		len(pins.InstalledObserver) != 0 || len(pins.OperatorApprover) != 0 ||
		pins.BaselineSHA256 != "" || pins.RetainedLeafSHA256 != "" {
		return nil, adminview.ErrConfiguration
	}
	observer, approver, err := f.loadKeys()
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	baseline, err := json.Marshal(expected.baseline)
	if err != nil {
		return nil, adminview.ErrConfiguration
	}
	pins.BaselineSHA256 = fmtPreparedLeafDigest(baseline)
	pins.RetainedLeafSHA256 = fmtPreparedLeafDigest(expected.der)
	pins.InstalledObserver, pins.OperatorApprover = observer, approver
	frozenDER := bytes.Clone(expected.der)
	sameScope := func(ctx context.Context) bool {
		if ctx == nil || ctx.Err() != nil {
			return false
		}
		current, err := o.current(ctx)
		return err == nil && ctx.Err() == nil && current.baseline == expected.baseline &&
			current.attempt == expected.attempt && bytes.Equal(current.der, frozenDER)
	}
	return incussetup.NewPreparedConfiguredCommissioningSource(pins, func(ctx context.Context) ([]byte, error) {
		if !sameScope(ctx) {
			return nil, adminview.ErrConfiguration
		}
		raw, err := f.readRecord(ctx, observer, approver)
		if err != nil || !sameScope(ctx) {
			return nil, adminview.ErrConfiguration
		}
		return raw, nil
	})
}
