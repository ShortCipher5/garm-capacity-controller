//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

const tier2ZFSInspectBudget = 10 * time.Second

type tier2ZFSReceiptSource struct {
	path, targetID, hostSHA string
	policy                  incussetup.Tier2StorageProbePolicy
}

type tier2LocalZFSReceipt struct {
	Protocol         string `json:"protocol"`
	Profile          string `json:"profile"`
	Enabled          bool   `json:"enabled"`
	TargetID         string `json:"target_id"`
	TargetHostSHA256 string `json:"target_host_sha256"`
	MachineIDSHA256  string `json:"machine_id_sha256"`
	ExecutableSHA256 string `json:"executable_sha256"`
	ExpiresUnixMS    int64  `json:"expires_unix_ms"`
}

func newTier2ZFSReceiptSource(entry incusSetupEntry, id string, target incussetup.Target) (*tier2ZFSReceiptSource, error) {
	if entry.ZFSProbeReceiptFile == "" && entry.ZFSProbeReceiptSHA256 == "" {
		return nil, nil
	}
	policy := incussetup.Tier2StorageProbePolicy{ReceiptSHA256: entry.ZFSProbeReceiptSHA256}
	hostSHA, ok := target.Tier2StorageProbeHostSHA256(id)
	if !ok || entry.StoragePreflightDriver != "zfs" || !policy.Valid() ||
		len(entry.ZFSProbeReceiptFile) > 4096 || !filepath.IsAbs(entry.ZFSProbeReceiptFile) ||
		filepath.Clean(entry.ZFSProbeReceiptFile) != entry.ZFSProbeReceiptFile || entry.ZFSProbeReceiptFile == "/" {
		return nil, adminview.ErrConfiguration
	}
	return &tier2ZFSReceiptSource{path: entry.ZFSProbeReceiptFile, targetID: id, hostSHA: hostSHA, policy: policy}, nil
}

func (s tier2ZFSReceiptSource) observe(ctx context.Context, fixed func(context.Context, incussetup.Tier2StorageProbePolicy, func(context.Context) bool) incussetup.Tier2StorageProbeEvidence) incussetup.Tier2StorageProbeEvidence {
	var empty incussetup.Tier2StorageProbeEvidence
	expiry, ok := s.current(time.Now())
	if !ok || ctx.Err() != nil {
		return empty
	}
	bounded, cancel := context.WithDeadline(ctx, expiry)
	defer cancel()
	guard := func(check context.Context) bool {
		if check.Err() != nil {
			return false
		}
		current, found := s.current(time.Now())
		return found && current.Equal(expiry) && check.Err() == nil
	}
	evidence := fixed(bounded, s.policy, guard)
	if !guard(bounded) {
		return empty
	}
	return evidence
}

func (s tier2ZFSReceiptSource) current(now time.Time) (time.Time, bool) {
	raw, err := readTier2BridgeFile(s.path, 8192, uint32(os.Geteuid()), nil)
	if err != nil {
		return time.Time{}, false
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != s.policy.ReceiptSHA256 {
		return time.Time{}, false
	}
	var r tier2LocalZFSReceipt
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF {
		return time.Time{}, false
	}
	canonical, err := json.Marshal(r)
	expiry := time.UnixMilli(r.ExpiresUnixMS)
	machine := incussetup.Tier2StorageProbePolicy{ReceiptSHA256: r.MachineIDSHA256}
	executable := incussetup.Tier2StorageProbePolicy{ReceiptSHA256: r.ExecutableSHA256}
	if err != nil || !bytes.Equal(canonical, raw) || !r.Enabled || r.Protocol != "garm-tier2-storage-inspect/v2" ||
		r.Profile != "garm-tier2-storage-passive-linux/v1" || r.TargetID != s.targetID || r.TargetHostSHA256 != s.hostSHA ||
		!machine.Valid() || !executable.Valid() || r.ExpiresUnixMS <= 0 || !expiry.After(now) {
		return time.Time{}, false
	}
	return expiry, true
}

// The local receipt is re-opened for each request; expiry/withdrawal short
// circuits before any fixed receiver request. The default ordinary SSH
// Incus observation remains available and does not attempt a storage probe.
func (s tier2ZFSReceiptSource) inspect(
	ordinary func(context.Context, *incussetup.Report) (incussetup.Report, error),
	fixed func(context.Context, incussetup.Tier2StorageProbePolicy, func(context.Context) bool) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error),
) func(context.Context) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
	return func(ctx context.Context) (incussetup.Report, incussetup.Tier2StorageProbeEvidence, error) {
		var empty incussetup.Tier2StorageProbeEvidence
		if ctx == nil || ordinary == nil || fixed == nil {
			return incussetup.Report{}, empty, incussetup.ErrTier2StorageObservation
		}
		if ctx.Err() != nil {
			return incussetup.Report{}, empty, ctx.Err()
		}
		if expiry, ok := s.current(time.Now()); ok && time.Now().Before(expiry) {
			deadline := time.Now().Add(tier2ZFSInspectBudget)
			if expiry.Before(deadline) {
				deadline = expiry
			}
			bounded, cancel := context.WithDeadline(ctx, deadline)
			defer cancel()
			if bounded.Err() != nil {
				return incussetup.Report{}, empty, bounded.Err()
			}
			// Recheck the same protected receipt at the fixed dispatch cutoff,
			// after preliminary Incus inspection. The callback is local only.
			stillAuthorized := func(check context.Context) bool {
				if check == nil || check.Err() != nil {
					return false
				}
				current, found := s.current(time.Now())
				return found && current.Equal(expiry) && time.Now().Before(expiry) && check.Err() == nil
			}
			// A launched fixed path never falls back to a second transport.
			report, evidence, err := fixed(bounded, s.policy, stillAuthorized)
			if evidence != empty && !stillAuthorized(bounded) {
				// A source withdrawn while it was reading no longer has
				// current authority to publish passive evidence.
				evidence = empty
			}
			return report, evidence, err
		}
		report, err := ordinary(ctx, nil)
		return report, empty, err
	}
}
