package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

// No input path, real counter, key or host identity is accepted. The
// disposable clock affects only synthetic samples, never the ledger clock.
type cpuStudy struct {
	Policy   pressurepolicy.FairUse `json:"policy"`
	Segments []struct {
		Seconds int64  `json:"seconds"`
		Busy    *int64 `json:"busy_bp,omitempty"`
		Reboot  bool   `json:"reboot,omitempty"`
		Gap     bool   `json:"gap,omitempty"`
	} `json:"segments"`
}

type cpuReading struct {
	Shared  admission.FairStatus           `json:"shared_host"`
	Charged map[string]admission.Resources `json:"charged_by_host"`
}

func cpuReport(in io.Reader, out io.Writer) error {
	var s cpuStudy
	if gatewayrpc.Decode(in, &s) != nil || !s.Policy.Valid() || len(s.Segments) < 1 || len(s.Segments) > 64 {
		return errors.New("supply a valid fair-use policy and 1 to 64 load segments")
	}
	var seconds int64
	for i, x := range s.Segments {
		// Align the final reading to a minute boundary. A short final
		// interval then lands in its own SQLite minute, even at one second.
		badTime := x.Seconds < 1 || x.Seconds > 26*3600 || i+1 < len(s.Segments) && x.Seconds%60 != 0
		// Never interpolate an unknown interval or treat it as idle.
		badGap := x.Gap && (x.Reboot || x.Seconds <= int64(pressurepolicy.MaxCounterGap/time.Second))
		if badTime || badGap || x.Gap != (x.Busy == nil) || x.Busy != nil && (*x.Busy < 0 || *x.Busy > 10000) {
			return fmt.Errorf("invalid duration, gap or load at segment %d", i+1)
		}
		seconds += x.Seconds
	}
	if seconds > 26*3600 {
		return errors.New("study exceeds 26 hours")
	}
	dir, err := os.MkdirTemp("", "capacity-sim-cpu-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "synthetic.db")
	ctx := context.Background()
	var report struct {
		Simulation  bool                `json:"simulation"`
		Elapsed     int64               `json:"elapsed_seconds"`
		Before      cpuReading          `json:"before_reopen"`
		After       cpuReading          `json:"after_reopen"`
		Destination string              `json:"new_reservation"`
		Final       admission.Resources `json:"total_charged"`
	}
	report.Simulation = true
	report.Elapsed = seconds
	end := time.Now().UTC().Truncate(time.Minute)
	report.Before, err = s.record(ctx, path, end.Add(-time.Duration(seconds)*time.Second))
	if err != nil {
		return err
	}
	store, err := admission.OpenSQLite(path, admission.Config{})
	if err != nil {
		return err
	}
	defer store.Close()
	if err = cpuInventory(ctx, store, false); err != nil {
		return err
	}
	report.After, err = readCPU(ctx, store)
	if err != nil {
		return err
	}
	// Try the preferred host first. Only a definitive refusal permits
	// considering the independently budgeted fallback with the same key.
	for _, id := range []string{"shared", "alternate"} {
		_, err = store.Admit(ctx, admission.Request{Key: "synthetic-next", Host: id, Pool: "work", Resources: queueUnit()})
		if errors.Is(err, admission.ErrDenied) {
			continue
		}
		if err != nil {
			return err
		}
		report.Destination = id
		break
	}
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		return err
	}
	if report.Destination == "" {
		report.Destination = "held"
	}
	report.Final = state.Allocated.Global
	return json.NewEncoder(out).Encode(report)
}

func readCPU(ctx context.Context, store *admission.SQLiteStore) (cpuReading, error) {
	state, err := store.ReadBrokerGrantState(ctx)
	if err != nil {
		return cpuReading{}, err
	}
	status, ok := state.FairUse["shared"]
	if !ok {
		return cpuReading{}, errors.New("shared host policy unavailable")
	}
	return cpuReading{Shared: status, Charged: state.Allocated.Hosts}, nil
}

func cpuInventory(ctx context.Context, store *admission.SQLiteStore, initial bool) error {
	fence, err := store.BeginReconciliation(ctx)
	if err != nil {
		return err
	}
	var snapshot admission.InventorySnapshot
	var bindings []admission.HostBinding
	for i, id := range []string{"shared", "alternate"} {
		stamp := time.Now().UTC()
		fingerprint := strings.Repeat(fmt.Sprint(i+1), 64)
		bindings = append(bindings, admission.HostBinding{Host: id, ServerName: id, ServerVersion: "synthetic", ObservedAt: stamp, ServerKeyFingerprint: fingerprint, OriginFingerprint: fingerprint, ScopeFingerprint: fingerprint})
		snapshot.Hosts = append(snapshot.Hosts, admission.HostObservation{Host: id, ObservedAt: stamp, Healthy: true, GarmComplete: true, IncusComplete: true, OperationsComplete: true, Bounded: true})
	}
	if err = store.BindHostIdentities(ctx, fence, bindings); err != nil {
		return err
	}
	if initial {
		snapshot.Resources = []admission.InventoryResource{{ID: "synthetic-original", Host: "shared", Pool: "work", Resources: queueUnit(), State: "running"}}
	}
	return store.CompleteReconciliation(ctx, fence, snapshot)
}

func (s cpuStudy) record(ctx context.Context, path string, start time.Time) (result cpuReading, err error) {
	budget := admission.Resources{CPU: 4000, RAM: 8192, Disk: 16384, Runners: 4}
	h := admission.Host{Budget: budget, Mode: "enabled", ObservedAt: time.Now().UTC()}
	cfg := admission.Config{
		Global: budget, MaxObservationAge: time.Minute,
		Hosts: map[string]admission.Host{"alternate": h},
		Pools: map[string]admission.Pool{"work": {Hosts: []string{"shared", "alternate"}, Budget: budget}},
	}
	h.FairUse = &s.Policy
	cfg.Hosts["shared"] = h
	store, err := admission.OpenSQLite(path, cfg)
	if err != nil {
		return result, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	if err = cpuInventory(ctx, store, true); err != nil {
		return result, err
	}
	if err = store.InitFleetObservations(ctx, 0); err != nil {
		return result, err
	}
	binding, err := store.LookupHostBinding(ctx, "shared")
	if err != nil {
		return result, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return result, err
	}
	defer clear(key)
	c := hostinventory.CPUCounters{Online: 4, Boot: strings.Repeat("a", 64), At: start.UnixMilli(), Uptime: 1000}
	publish := func(busy uint64) error {
		at := time.UnixMilli(c.At).UTC()
		c.Execution = &busy
		sample := hostinventory.OSMetrics{Counters: &c, ObservedUnixMillis: c.At, CPUWindowMillis: 1000, CPUNonIdleBP: &busy}
		var nonce [32]byte
		rand.Read(nonce[:])
		challenge := hex.EncodeToString(nonce[:])
		wire, e := hostinventory.EncodeSignedMetrics(challenge, sample, key)
		if e != nil {
			return e
		}
		verified, e := hostinventory.VerifySignedMetrics(wire, challenge, pub, at, at)
		if e != nil {
			return e
		}
		point := admission.FleetObservation{ObservedAt: at, OS: &verified, OSBindingSequence: binding.Sequence}
		return store.RecordFleetObservations(ctx, 0, at, map[string]admission.FleetObservation{"shared": point}, 48*time.Hour)
	}
	if err = publish(0); err != nil {
		return result, err
	}
	for i, x := range s.Segments {
		if x.Reboot {
			c.Boot = fmt.Sprintf("%064x", i+1)
			c.Ticks = [8]uint64{}
			c.Uptime = 0
		}
		for left := x.Seconds; left > 0; {
			step := min(left, 60)
			left -= step
			c.At += step * 1000
			c.Uptime += step * 1000
			if x.Gap {
				continue
			}
			// Synthetic 10,000 ticks per second give an exact basis-point split.
			rate := *x.Busy
			c.Ticks[0] += uint64(step * rate)
			c.Ticks[3] += uint64(step * (10000 - rate))
			if err = publish(uint64(rate)); err != nil {
				return result, err
			}
		}
	}
	return readCPU(ctx, store)
}
