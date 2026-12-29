//go:build linux

// Package laneprovision implements the unattended-replenishment lane state
// machine for #916: from admitted demand and proven headroom, through
// allocation, generation enrollment and authority commissioning, to a lane
// the existing writer admission can place. The provisioner is a reconciler,
// not an authority: every physical or signed action goes through an Effect
// implemented by an existing authorized path, and every phase is durable and
// idempotent across retries, lost acknowledgements and restarts. An
// ambiguous phase holds with a classified reason; no replacement lane may
// occupy a charge an unresolved lane still holds.
package laneprovision

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"golang.org/x/sys/unix"
)

var (
	// ErrHeld marks a lane that holds with a classified reason instead of
	// progressing. Callers read HoldReason.
	ErrHeld       = errors.New("lane provision held; see hold reason")
	ErrIneligible = errors.New("host or workflow ineligible for a new lane")
)

// LaneKey adds local journal operations to the identity shared with the
// admission transaction. Each independent pool has its own epoch sequence.
type LaneKey admission.DirLaneIdentity

func (k LaneKey) valid() bool {
	return k.Controller != "" && k.GroupID != "" && k.Host != "" && k.Epoch >= 1 &&
		!strings.ContainsRune(k.Controller, 0) && !strings.ContainsRune(k.GroupID, 0) && !strings.ContainsRune(k.Host, 0) && !strings.ContainsRune(k.Pool, 0)
}

func (k LaneKey) id() string {
	return admission.DirLaneIdentity(k).Digest()
}

// dirID identifies the per-host journal directory (epoch-independent).
func (k LaneKey) dirID() string {
	base := k
	base.Epoch = 0
	return base.id()
}

// LaneState is the durable state of one lane. Transitions are append-only in
// the journal; state is always derivable from the records on disk.
type LaneState struct {
	Version int     `json:"version"`
	Key     LaneKey `json:"key"`
	// Sealed records the epoch whose turnover completed; the journal then
	// serves the next epoch (the sealed state is archived as
	// sealed-<epoch>.json inside the lane directory).
	Sealed bool `json:"sealed,omitempty"`
	// Phase is one of: reserving, allocating, enrolling, attaching,
	// commissioning, ready, held, sealed.
	Phase      string `json:"phase"`
	HoldReason string `json:"hold_reason,omitempty"`
	// Only a classified effect failure, never the raw RPC error. Optional for
	// existing journals. An exhausted retry budget must not erase the cause.
	LastEffectFailure string `json:"last_effect_failure,omitempty"`
	// HoldPhase is the phase a held lane resumes from; empty when running.
	HoldPhase string                     `json:"hold_phase,omitempty"`
	Records   map[string]json.RawMessage `json:"records,omitempty"`
	Demand    *DemandItem                `json:"demand,omitempty"`
	Attempts  map[string]int             `json:"attempts,omitempty"`
	CreatedAt time.Time                  `json:"created_at"`
	UpdatedAt time.Time                  `json:"updated_at"`
}

// A checkpoint always stores the next phase together with the receipt
// prefix. Never infer completion from an unfamiliar phase after a restart.
func (s LaneState) validCheckpoint(dir string) bool {
	if s.Version != 1 || !s.Key.valid() || s.Key.dirID() != dir || s.Sealed != (s.Phase == "sealed") {
		return false
	}
	phase := s.Phase
	if phase == "held" {
		if s.HoldReason == "" || s.HoldPhase == "sealed" {
			return false
		}
		phase = s.HoldPhase
	} else if s.HoldReason != "" || s.HoldPhase != "" {
		return false
	}
	phases := []string{"reserving", "allocating", "enrolling", "attaching", "commissioning", "ready"}
	if phase == "sealed" {
		phase = "ready"
	}
	n := slices.Index(phases, phase)
	if n < 0 || len(s.Records) != n || (n > 0 || s.Attempts["reserving"] > 0) && s.Demand == nil {
		return false
	}
	for _, name := range phases[:n] {
		if !validReceipt(s.Records[name]) || s.Attempts[name] < 1 {
			return false
		}
	}
	for name, count := range s.Attempts {
		i := slices.Index(phases, name)
		if i < 0 || i > n || name == "ready" || count < 0 {
			return false
		}
	}
	return true
}
func validReceipt(raw json.RawMessage) bool {
	raw = bytes.TrimSpace(raw)
	return len(raw) > 0 && raw[0] == '{' && json.Valid(raw)
}

func (s LaneState) terminalReady() bool { return s.Phase == "ready" }

const SuccessorAdmissionRequired = "successor_admission_required"

// Classified hold errors returned by effects. The provisioner persists the
// class; resume policy is per class (see contract in
// docs/unattended-replenishment-916.md).
type HoldError struct {
	Class string
	Err   error
}

func (e HoldError) Error() string { return fmt.Sprintf("%s: %v", e.Class, e.Err) }
func (e HoldError) Unwrap() error { return e.Err }

// beforeMutation marks only a local read that failed before an effect was
// sent. A failed mutation RPC must never acquire this classification.
type beforeMutation struct{ HoldError }

func (e beforeMutation) Unwrap() error { return e.HoldError }

func Classify(err error) string {
	if errors.Is(err, admission.ErrDirLaneUpgradeRequired) {
		return "legacy_lane_reconciliation_required"
	}
	var h HoldError
	if errors.As(err, &h) {
		return h.Class
	}
	switch {
	case errors.Is(err, ErrIneligible):
		return "ineligible"
	default:
		return "effect_failed"
	}
}

// Effects are the authorized actions the provisioner may request. Each
// implementation must itself be idempotent and crash-resumable (the existing
// AllocateStorage phase intent, EnrollGuardedDirGeneration chain, writer
// route attach and protected broker commissioning already are).
type Effects interface {
	// Reserve accounts one in-flight lane against the shared group cap and
	// returns a durable reservation record. Reserve and Release are counted
	// exactly once per lane id.
	SelectDemand(ctx context.Context, key LaneKey) (DemandItem, error)
	Reserve(ctx context.Context, key LaneKey, laneID string, item DemandItem) (json.RawMessage, error)
	Release(ctx context.Context, key LaneKey, laneID string) error
	// Allocate runs dircustody.AllocateStorage with durable phase intent and
	// returns the exact allocation result bytes. It receives the durable
	// reservation record so the exact reserved repository, workflow
	// definition and job drive the allocation even if the queue changes.
	Allocate(ctx context.Context, key LaneKey, reservation json.RawMessage) (json.RawMessage, error)
	// EnrollGeneration chains the fresh generation for this allocation.
	EnrollGeneration(ctx context.Context, key LaneKey, allocation json.RawMessage) (json.RawMessage, error)
	// AttachRoute attaches the guarded-dir writer route with policy pins.
	AttachRoute(ctx context.Context, key LaneKey, allocation, generation json.RawMessage) (json.RawMessage, error)
	// CommissionBroker commissions the isolated broker for the exact
	// allocation through the protected commissioning path.
	CommissionBroker(ctx context.Context, key LaneKey, allocation json.RawMessage) (json.RawMessage, error)
	// Eligible gates host/workflow eligibility (rollout-admitted, onboarded,
	// allowlisted). Ineligible lanes never mutate anything.
	Eligible(ctx context.Context, key LaneKey) error
	// Paused reports operator pause/drain. Paused lanes hold without effects.
	Paused(ctx context.Context) (bool, string, error)
}

// Provisioner drives lanes from a root directory. One root serves one
// controller; each lane gets a locked journal directory beneath it.
type Provisioner struct {
	root   string
	fx     Effects
	maxTry int
	now    func() time.Time
}

func NewProvisioner(root string, fx Effects, maxAttempts int) (*Provisioner, error) {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" || fx == nil {
		return nil, ErrHeld
	}
	if maxAttempts < 1 {
		maxAttempts = 3
	}
	if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, ErrHeld
	}
	return &Provisioner{root: root, fx: fx, maxTry: maxAttempts, now: func() time.Time { return time.Now().UTC() }}, nil
}

func (p *Provisioner) laneDir(key LaneKey) string { return filepath.Join(p.root, key.dirID()) }

// NextEpoch returns the epoch for the next lane on a host: one past the
// sealed journal, or 1 when no journal exists. A lane that is not sealed
// (ready/held) yields no new epoch, so a held charge is never displaced by
// a replacement.
func (p *Provisioner) NextEpoch(key LaneKey) (uint64, error) {
	lk, err := lockLane(p.laneDir(key))
	if err != nil {
		return 0, err
	}
	defer lk.Close()
	st, err := readLane(lk)
	if err != nil {
		return 0, err
	}
	if st.Key.Epoch == 0 {
		return 1, nil
	}
	if st.Sealed {
		return st.Key.Epoch + 1, nil
	}
	return 0, ErrHeld
}

// Drive reconciles one lane to ready, or holds with a classified reason. It
// is safe to call repeatedly: every phase checks its durable record first.
func (p *Provisioner) Drive(ctx context.Context, key LaneKey) (LaneState, error) {
	var out LaneState
	if ctx == nil || ctx.Err() != nil || !key.valid() {
		return out, ErrHeld
	}
	dir := p.laneDir(key)
	lk, err := lockLane(dir)
	if err != nil {
		return out, err
	}
	defer lk.Close()
	st, err := readLane(lk)
	if err != nil {
		return out, err
	}
	if st.Sealed {
		if st.Key.Epoch == ^uint64(0) || key.Epoch != st.Key.Epoch+1 {
			return st, ErrHeld
		}
		if err := archiveLane(lk, st); err != nil {
			return st, err
		}
		st = LaneState{}
	} else if st.Key.Epoch != 0 && st.Key != key || st.Key.Epoch == 0 && key.Epoch != 1 {
		return st, ErrHeld
	}
	if st.Key.Epoch == 0 {
		if len(st.Records) != 0 {
			return st, ErrHeld
		}
		st = LaneState{Version: 1, Key: key, Phase: "reserving", CreatedAt: p.now()}
	}
	if st.terminalReady() {
		return st, nil
	}
	if st.Phase == "held" && st.HoldPhase != "" {
		// Resume the interrupted phase; the previous hold reason stays in the
		// archived attempts but no longer gates the lane.
		st.Phase = st.HoldPhase
		st.HoldReason = ""
		st.HoldPhase = ""
	}
	if st.Attempts == nil {
		st.Attempts = map[string]int{}
	}
	if st.Records == nil {
		st.Records = map[string]json.RawMessage{}
	}
	if paused, reason, err := p.fx.Paused(ctx); err != nil {
		return p.hold(lk, st, Classify(err))
	} else if paused {
		return p.hold(lk, st, reasonOr(reason, "paused"))
	}
	// Eligibility gates every drive: a host or workflow that becomes
	// ineligible between attempts holds before any further mutation.
	if err := p.fx.Eligible(ctx, key); err != nil {
		return p.hold(lk, st, Classify(err))
	}
	if st.Phase == "reserving" && st.Demand == nil {
		item, err := p.fx.SelectDemand(ctx, key)
		if err != nil {
			return p.hold(lk, st, Classify(err))
		}
		st.Demand = &item
	}
	for _, phase := range []struct {
		name string
		run  func() (json.RawMessage, error)
		next string
	}{
		{"reserving", func() (json.RawMessage, error) { return p.fx.Reserve(ctx, key, key.id(), *st.Demand) }, "allocating"},
		{"allocating", func() (json.RawMessage, error) { return p.fx.Allocate(ctx, key, st.Records["reserving"]) }, "enrolling"},
		{"enrolling", func() (json.RawMessage, error) { return p.fx.EnrollGeneration(ctx, key, st.Records["allocating"]) }, "attaching"},
		{"attaching", func() (json.RawMessage, error) {
			return p.fx.AttachRoute(ctx, key, st.Records["allocating"], st.Records["enrolling"])
		}, "commissioning"},
		{"commissioning", func() (json.RawMessage, error) { return p.fx.CommissionBroker(ctx, key, st.Records["allocating"]) }, "ready"},
	} {
		if st.Phase != phase.name {
			continue // already past it
		}
		if paused, reason, err := p.fx.Paused(ctx); err != nil {
			return p.hold(lk, st, Classify(err))
		} else if paused {
			return p.hold(lk, st, reasonOr(reason, "paused"))
		}
		if st.Attempts[phase.name] >= p.maxTry {
			return p.hold(lk, st, "retry_budget_exhausted")
		}
		// Persist the exact work and attempt before the effect can commit.
		st.LastEffectFailure = ""
		st.Attempts[phase.name]++
		if err := writeLane(lk, st); err != nil {
			return st, err
		}
		rec, err := phase.run()
		if err != nil {
			st.LastEffectFailure = Classify(err)
			_, unsent := err.(beforeMutation)
			definiteRefusal := phase.name == "reserving" && (st.LastEffectFailure == SuccessorAdmissionRequired || st.LastEffectFailure == "capacity_in_flight" || st.LastEffectFailure == "lane_plan_changed")
			if unsent || definiteRefusal {
				// Refund only this definite pre-mutation refusal. Preserve an
				// older uncertain attempt and the exact demand it identifies.
				st.Attempts[phase.name]--
				if phase.name == "reserving" && st.Attempts[phase.name] == 0 {
					st.Demand = nil
				}
			}
			return p.hold(lk, st, st.LastEffectFailure)
		}
		if !validReceipt(rec) {
			return p.hold(lk, st, "invalid_effect_receipt")
		}
		st.Records[phase.name] = rec
		st.Phase = phase.next
		st.UpdatedAt = p.now()
		if err := writeLane(lk, st); err != nil {
			return p.hold(lk, st, "lane_record_write_failed")
		}
	}
	if !st.terminalReady() || !st.validCheckpoint(key.dirID()) {
		return st, ErrHeld
	}
	return st, writeLane(lk, st)
}

// Seal marks a lane whose slot was released by the normal writer release
// path; the journal stays for audit, the reservation is freed exactly once.
func (p *Provisioner) Seal(ctx context.Context, key LaneKey) error {
	if ctx == nil || ctx.Err() != nil || !key.valid() {
		return ErrHeld
	}
	dir := p.laneDir(key)
	lk, err := lockLane(dir)
	if err != nil {
		return err
	}
	defer lk.Close()
	st, err := readLane(lk)
	if err != nil {
		return err
	}
	if st.Key != key {
		return ErrHeld
	}
	if st.Sealed {
		return nil
	}
	if !st.terminalReady() || len(st.Records["reserving"]) == 0 {
		return ErrHeld
	}
	if err := p.fx.Release(ctx, key, key.id()); err != nil {
		return err
	}
	st.Sealed = true
	st.Phase = "sealed"
	st.UpdatedAt = p.now()
	return writeLane(lk, st)
}

// HoldReason returns the durable hold reason for a lane ("" when not held).
func (p *Provisioner) HoldReason(key LaneKey) (string, error) {
	lk, err := lockLane(p.laneDir(key))
	if err != nil {
		return "", err
	}
	defer lk.Close()
	st, err := readLane(lk)
	if err != nil {
		return "", err
	}
	return st.HoldReason, nil
}

// LaneStatus returns the durable state of a host's current lane (zero state
// when none exists). DriveDemand uses it to distinguish a fresh host, a
// sealed epoch and a live/held lane that must resume its own operation.
func (p *Provisioner) LaneStatus(key LaneKey) (LaneState, error) {
	lk, err := lockLane(p.laneDir(key))
	if err != nil {
		return LaneState{}, err
	}
	defer lk.Close()
	return readLane(lk)
}

// SealedAllocationDigest returns the allocation digest of the archived sealed
// epoch immediately before key.Epoch, reading without flocking:
// sealed-<n>.json is immutable once written, so this is safe to call from
// inside an effect that runs while Drive holds the lane lock. "" when the
// archive does not exist (no prior epoch yet).
func (p *Provisioner) SealedAllocationDigest(key LaneKey) (string, error) {
	if key.Epoch < 2 {
		return "", nil
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, p.laneDir(key), &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return "", ErrHeld
	}
	dir := os.NewFile(uintptr(fd), "lane-read")
	defer dir.Close()
	raw, err := readLaneRecord(dir, fmt.Sprintf("sealed-%d.json", key.Epoch-1))
	if errors.Is(err, errRecordAbsent) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return allocationDigestFromLane(raw, key)
}

// PriorAllocationDigest returns the allocation digest of the sealed epoch
// immediately before key.Epoch ("" when there is none). The lane-attach
// supersede rule names this exact original; a fresh lane never supersedes by
// name, index or pathname. Both archive layouts are accepted: the sealed
// journal may still be the live lane.json (not yet renamed) or the archived
// sealed-<epoch>.json.
func (p *Provisioner) PriorAllocationDigest(key LaneKey) (string, error) {
	if key.Epoch < 2 {
		return "", nil
	}
	lk, err := lockLane(p.laneDir(key))
	if err != nil {
		return "", err
	}
	defer lk.Close()
	if raw, err := readLaneRecord(lk, fmt.Sprintf("sealed-%d.json", key.Epoch-1)); err == nil {
		return allocationDigestFromLane(raw, key)
	} else if !errors.Is(err, errRecordAbsent) {
		return "", err
	}
	st, err := readLane(lk)
	if err != nil {
		return "", err
	}
	if st.Key.Epoch != key.Epoch-1 || !st.Sealed {
		return "", nil
	}
	return allocationDigestFromLane(mustMarshalLane(st), key)
}

func allocationDigestFromLane(raw []byte, key LaneKey) (string, error) {
	var st LaneState
	if err := json.Unmarshal(raw, &st); err != nil || !st.Sealed || st.Key.Epoch != key.Epoch-1 || !st.validCheckpoint(key.dirID()) {
		return "", ErrHeld
	}
	alloc, ok := st.Records["allocating"]
	if !ok || len(alloc) == 0 {
		return "", nil
	}
	var out dircustody.AllocationResult
	if err := json.Unmarshal(alloc, &out); err != nil || !out.Allocation.Valid() {
		return "", ErrHeld
	}
	return out.Allocation.Digest(), nil
}

var errRecordAbsent = errors.New("lane journal record absent")

// readLaneRecord reads one strictly-shaped record from a locked lane dir.
func readLaneRecord(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, errRecordAbsent
	}
	if err != nil {
		return nil, ErrHeld
	}
	defer unix.Close(fd)
	var sb unix.Stat_t
	if unix.Fstat(fd, &sb) != nil || sb.Mode != unix.S_IFREG|0o600 || sb.Uid != uint32(os.Geteuid()) || sb.Size <= 0 || sb.Size > 1<<20 {
		return nil, ErrHeld
	}
	raw := make([]byte, sb.Size)
	if n, err := unix.Pread(fd, raw, 0); err != nil || n != len(raw) {
		return nil, ErrHeld
	}
	return raw, nil
}

func mustMarshalLane(st LaneState) []byte {
	raw, err := json.Marshal(st)
	if err != nil {
		return nil
	}
	return raw
}

func (p *Provisioner) hold(lk *os.File, st LaneState, reason string) (LaneState, error) {
	holdPhase := st.Phase
	if holdPhase == "" {
		// A hold taken before the lane initialized (pause/drain or
		// ineligibility gate) resumes at the first phase.
		holdPhase = "reserving"
	}
	st.HoldPhase = holdPhase
	st.Phase = "held"
	st.HoldReason = reason
	st.UpdatedAt = p.now()
	_ = writeLane(lk, st) // best effort: the returned state always carries it
	return st, ErrHeld
}

func reasonOr(reason, fallback string) string {
	if reason == "" {
		return fallback
	}
	return reason
}

const laneFile = "lane.json"

func archiveLane(dir *os.File, st LaneState) error {
	arch := fmt.Sprintf("sealed-%d.json", st.Key.Epoch)
	fd := int(dir.Fd())
	if err := unix.Linkat(fd, laneFile, fd, arch, 0); err != nil {
		if !errors.Is(err, unix.EEXIST) {
			return err
		}
		prior, err := readLaneRecord(dir, arch)
		if err != nil || !bytes.Equal(prior, mustMarshalLane(st)) {
			return ErrHeld
		}
	}
	return unix.Fsync(fd)
}

func lockLane(dir string) (*os.File, error) {
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" {
		return nil, ErrHeld
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, ErrHeld
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, ErrHeld
	}
	f := os.NewFile(uintptr(fd), dir)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode != unix.S_IFDIR|0700 || st.Uid != uint32(os.Geteuid()) {
		f.Close()
		return nil, ErrHeld
	}
	if unix.Flock(fd, unix.LOCK_EX) != nil {
		_ = f.Close()
		return nil, ErrHeld
	}
	return f, nil
}

func readLane(dir *os.File) (LaneState, error) {
	var st LaneState
	fd, err := unix.Openat(int(dir.Fd()), laneFile, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ENOENT) {
		return st, nil
	}
	if err != nil {
		return st, ErrHeld
	}
	defer unix.Close(fd)
	var sb unix.Stat_t
	if unix.Fstat(fd, &sb) != nil || sb.Mode != unix.S_IFREG|0o600 || sb.Uid != uint32(os.Geteuid()) || sb.Size <= 0 || sb.Size > 1<<20 {
		return st, ErrHeld
	}
	raw := make([]byte, sb.Size)
	if n, err := unix.Pread(fd, raw, 0); err != nil || n != len(raw) || json.Unmarshal(raw, &st) != nil || !st.validCheckpoint(filepath.Base(dir.Name())) {
		return LaneState{}, ErrHeld
	}
	return st, nil
}

func writeLane(dir *os.File, st LaneState) error {
	raw, err := json.Marshal(st)
	if err != nil || len(raw) == 0 || len(raw) > 1<<20 {
		return ErrHeld
	}
	// The exclusive directory lock excludes another writer. Only this
	// uncommitted temporary name can survive a crash before rename.
	tmp := ".lane-writing"
	if err := unix.Unlinkat(int(dir.Fd()), tmp, 0); err != nil && !errors.Is(err, unix.ENOENT) {
		return ErrHeld
	}
	fd, err := unix.Openat(int(dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return ErrHeld
	}
	if unix.Ftruncate(fd, 0) != nil {
		_ = unix.Close(fd)
		return ErrHeld
	}
	if n, err := unix.Pwrite(fd, raw, 0); err != nil || n != len(raw) {
		_ = unix.Close(fd)
		return ErrHeld
	}
	if err := unix.Fsync(fd); err != nil {
		_ = unix.Close(fd)
		return ErrHeld
	}
	if err := unix.Close(fd); err != nil {
		return ErrHeld
	}
	if unix.Renameat(int(dir.Fd()), tmp, int(dir.Fd()), laneFile) != nil {
		return ErrHeld
	}
	return dir.Sync()
}
