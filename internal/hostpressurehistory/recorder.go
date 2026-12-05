package hostpressurehistory

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

// Recorder appends successful reads from one pressure gate. The trusted
// caller must supply a deployment-owned Authority and authenticated Sampler.
// This adapter does not establish either, authorize placement, or expose
// enrollment material. It is not a runtime collector.
type Recorder struct {
	mu      sync.Mutex
	gate    *enrolledmonitoring.Gate[hosthealth.HostPressureWireV1]
	history *History
	scope   Scope
	bootID  string
}

// NewRecorder derives storage scope and gate from one copied value. A
// preconstructed gate cannot be paired with an unrelated enrollment.
func NewRecorder(history *History, config enrolledmonitoring.OptIn,
	authority enrolledmonitoring.Authority,
	sampler enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1],
) (*Recorder, error) {
	if history == nil {
		return nil, ErrInvalid
	}
	gate, err := enrolledmonitoring.NewPressure(config, authority, sampler)
	if err != nil {
		return nil, err
	}
	// Enrollment consists exclusively of string/integer fields. Encode this
	// fixed struct, not a map or remote identity, and never retain raw pins.
	scope, err := ScopeForEnrollment(config.Enrollment)
	if err != nil {
		return nil, err
	}
	return &Recorder{gate: gate, history: history, scope: scope, bootID: config.Observer.BootID}, nil
}

// ScopeForEnrollment derives the opaque storage key only. It does not
// authenticate the supplied enrollment or authorize reads or writes.
func ScopeForEnrollment(enrollment enrolledmonitoring.Enrollment) (Scope, error) {
	if !validID(enrollment.HostID) {
		return Scope{}, ErrInvalid
	}
	encoded, err := json.Marshal(enrollment)
	if err != nil {
		return Scope{}, ErrInvalid
	}
	digest := sha256.Sum256(append([]byte("garm/host-pressure-history/enrollment/v1\x00"), encoded...))
	return Scope{enrollment.HostID, hex.EncodeToString(digest[:])}, nil
}

// NewScopedReader constructs an immutable read adapter with no sampler or
// capture authority. Callers must still check current roster authority.
func NewScopedReader(history *History, scope Scope) (*Recorder, error) {
	if history == nil || !validScope(scope) {
		return nil, ErrInvalid
	}
	return &Recorder{history: history, scope: scope}, nil
}

// Capture stores only reported values and exact controller receipt time.
// A failed read, a boot mismatch, or an observation with none of this
// adapter's supported measurements appends nothing.
// A recorded observation is historical: the gate verified it at read time.
// Revocation can occur after Read returns and before append; recording is not
// atomic with lease withdrawal and does not imply a live lease or freshness.
func (r *Recorder) Capture(ctx context.Context) error {
	if r == nil || r.gate == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalid
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	sample, err := r.gate.Read(ctx)
	if err != nil {
		return err
	}
	wire := sample.Value
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if wire.BootID != r.bootID || sample.Observer.BootID != r.bootID {
		return ErrInvalid
	}
	obs := Observation{BootID: r.bootID, ObservedAt: sample.ObservedAt}
	if wire.MemoryAvailableBytes != nil {
		obs.MemoryAvailableBytes = Measurement{true, *wire.MemoryAvailableBytes}
	}
	if wire.MemoryFull != nil {
		obs.MemoryFullAvg10Hundredths = Measurement{true, uint64(wire.MemoryFull.Avg10Hundredths)}
	}
	if wire.IOFull != nil {
		obs.IOFullAvg10Hundredths = Measurement{true, uint64(wire.IOFull.Avg10Hundredths)}
	}
	if !obs.MemoryAvailableBytes.Available && !obs.MemoryFullAvg10Hundredths.Available && !obs.IOFullAvg10Hundredths.Available {
		return ErrInvalid
	}
	return r.history.Record(r.scope, obs)
}
