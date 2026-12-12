package hostmetrics

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"net"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
)

// FleetConfiguration enrolls independently reviewed SSH host keys and OS
// signing keys. Browser requests cannot trigger probes or configure these pins.
type FleetConfiguration struct {
	RetentionDays int                      `json:"retention_days,omitempty"`
	Hosts         map[string]FleetOSSource `json:"hosts,omitempty"`
	KeyFiles      map[string]string        `json:"ssh_key_files,omitempty"`
}

type FleetOSSource struct {
	Inventory       sshinventory.Config `json:"inventory"`
	Signer          string              `json:"signing_public_key"`
	BindingSequence int64               `json:"host_binding_sequence"`
}

type fleetOSReader struct {
	client  *sshinventory.Client
	pin     ed25519.PublicKey
	binding int64
}

func (c FleetConfiguration) sources() (map[string]fleetOSReader, error) {
	if c.RetentionDays < 0 || c.RetentionDays > int(admission.FleetObservationRetention/(24*time.Hour)) || len(c.Hosts) > 64 || len(c.KeyFiles) > 64 {
		return nil, ErrConfiguration
	}
	for key, path := range c.KeyFiles {
		if !validHost(key) || !filepath.IsAbs(path) {
			return nil, ErrConfiguration
		}
	}
	resolve := sshinventory.PrivateKeyFiles(c.KeyFiles)
	out := make(map[string]fleetOSReader, len(c.Hosts))
	keys, endpoints := map[string]bool{}, map[string]bool{}
	for host, entry := range c.Hosts {
		pin, err := hex.DecodeString(entry.Signer)
		if err != nil || hex.EncodeToString(pin) != entry.Signer || !ed25519key.ValidPublicKey(pin) || keys[entry.Signer] ||
			!validHost(host) || entry.BindingSequence <= 0 || entry.Inventory.User != "garm-inventory" || c.KeyFiles[entry.Inventory.CredentialRef] == "" {
			return nil, ErrConfiguration
		}
		ip := net.ParseIP(entry.Inventory.Address)
		if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
			return nil, ErrConfiguration
		}
		target := net.JoinHostPort(ip.String(), strconv.Itoa(int(entry.Inventory.Port)))
		if endpoints[target] {
			return nil, ErrConfiguration
		}
		client, err := sshinventory.New(entry.Inventory, resolve)
		if err != nil {
			return nil, ErrConfiguration
		}
		keys[entry.Signer], endpoints[target] = true, true
		out[host] = fleetOSReader{client, ed25519.PublicKey(pin), entry.BindingSequence}
	}
	return out, nil
}

// StartFleetObservations records host metrics separately from the Incus guest
// project collector. An empty roster still retains the ledger's runner states.
func StartFleetObservations(ctx context.Context, config FleetConfiguration, store *admission.SQLiteStore, generation uint64, log func(string)) (func(), error) {
	sources, err := config.sources()
	if err != nil || ctx == nil || store == nil {
		return nil, ErrConfiguration
	}
	initial, err := store.ReadSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	for host, source := range sources {
		if _, enrolled := initial.Config.Hosts[host]; !enrolled || initial.HostBindings[host].Sequence != source.binding {
			return nil, ErrConfiguration
		}
	}
	if err := store.InitFleetObservations(ctx, generation); err != nil {
		return nil, err
	}
	retention := admission.FleetObservationRetention
	if config.RetentionDays > 0 {
		retention = time.Duration(config.RetentionDays) * 24 * time.Hour
	}
	run, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		ticker := time.NewTicker(DefaultInterval)
		defer ticker.Stop()
		for run.Err() == nil {
			poll, stop := context.WithTimeout(run, defaultSweepTimeout)
			err := collectFleetObservations(poll, sources, store, generation, retention)
			stop()
			if err != nil && log != nil && run.Err() == nil {
				log("fleet history observation unavailable")
			}
			select {
			case <-run.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return func() { cancel(); <-done }, nil
}

func collectFleetObservations(ctx context.Context, sources map[string]fleetOSReader, store *admission.SQLiteStore, generation uint64, retention time.Duration) error {
	// Fence remote reads as well as persistence after active writer handover.
	if generation != 0 {
		_, auth, err := store.LookupTier1Activation(ctx)
		if err != nil || auth.Status != "active" || auth.Generation != generation || auth.AuthorityID != store.WriterAuthorityID() {
			return admission.ErrTier1WriterAuthority
		}
	}
	ledgerAt := time.Now().UTC()
	state, err := store.ReadFleetRunnerSnapshot(ctx)
	if err != nil {
		return err
	}
	points := make(map[string]admission.FleetObservation, len(state.Config.Hosts))
	for host, states := range state.HostRunnerStates {
		epoch := state.RunnerHostEpochs[host]
		charged := state.Allocated.Hosts[host]
		points[host] = admission.FleetObservation{RunnerObservedAt: &ledgerAt, RunnerHostEpoch: &epoch, RunnerStates: &states, Charged: &charged}
	}
	var mu sync.Mutex
	var pending sync.WaitGroup
	for host, source := range sources {
		if _, enrolled := state.Config.Hosts[host]; !enrolled || state.HostBindings[host].Sequence != source.binding {
			continue
		}
		pending.Go(func() {
			sample, err := source.client.ReadSignedMetrics(ctx, source.pin)
			if err != nil {
				return
			}
			mu.Lock()
			point := points[host]
			point.OS = &sample
			point.OSBindingSequence = source.binding
			points[host] = point
			mu.Unlock()
		})
	}
	pending.Wait()
	at := time.Now().UTC()
	for host, point := range points {
		point.ObservedAt = at
		points[host] = point
	}
	return store.RecordFleetObservations(ctx, generation, at, points, retention)
}
