//go:build linux

package jobcounters

import (
	"context"
	"encoding/hex"
	"fmt"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

// HeldWorkload is the narrow typed consumer contract required from the trusted
// provider/owner boundary to establish exact-job counter custody.
//
// No ordinary lookup by runner name, PID, cgroup path, or claimed mutable UUID
// can satisfy this contract: the boundary must hold the original kernel
// workload descriptor and revalidate local custody on every Current() check.
//
// Remaining Tier 1 owner dependency (not yet exposed on main or #660/#717/#721):
//   - Call site: internal/nativecontrol.(*executionOwner).observe after
//     o.api.ObserveGuestIncarnation(ctx, execution.prepared, id) in
//     internal/nativecontrol/owner_linux.go.
//   - Required capability: hold an independently qualified borrowed procfs root
//     on the native owner, derive nativeapi.GuestCounterWorkload via
//     execution.guest.ObserveCounterWorkload(ctx, procRoot), enrich it via
//     workload.ObserveOrigin(ctx, o.api, execution.guest), and wrap it with
//     NewNativeHeldWorkload(origin, ownerEpochCurrent).
//   - Required lifetime: keep the borrowed procfs root and GuestIncarnation
//     open through the sample window, and revoke ownerEpochCurrent on owner
//     fence, stop/retirement, or process restart without provable continuity.
type HeldWorkload interface {
	ResourceID() string
	DomainID() string
	PolicyDigest() string
	RuntimeIncarnation() cihealth.StockRunnerIncarnation
	InstanceCreatedAt() time.Time
	AllocationObservedAt() time.Time
	CgroupIdentity() (dev, ino uint64)
	OpenWorkload(ctx context.Context) (initPID int, cgroup *os.File, err error)
	Current() bool
}

// diskQualifiedWorkload is an optional extension implemented by a trusted
// owner boundary that has independently bound the exact workload incarnation
// to its own block device and occupied-filesystem reader.
type diskQualifiedWorkload interface {
	WorkloadDiskCustody() (DiskCustody, bool)
}

func workloadDiskCustody(w HeldWorkload) DiskCustody {
	if dq, ok := w.(diskQualifiedWorkload); ok {
		if disk, qualified := dq.WorkloadDiskCustody(); qualified && disk.valid() {
			if _, err := disk.readUsed(); err == nil {
				return disk
			}
		}
	}
	return DiskCustody{}
}

type nativeHeldWorkload struct {
	origin       nativeapi.GuestCounterOrigin
	ownerCurrent func() bool
	revoked      atomic.Bool
}

// NewNativeHeldWorkload adapts an authenticated nativeapi.GuestCounterOrigin
// and the trusted owner's local epoch/liveness check into HeldWorkload.
// Loss of either owner-epoch custody or kernel workload custody permanently
// latches this handle closed.
func NewNativeHeldWorkload(origin nativeapi.GuestCounterOrigin, ownerCurrent func() bool) (HeldWorkload, error) {
	if ownerCurrent == nil || !ownerCurrent() || !origin.Current() {
		return nil, fmt.Errorf("%w: native workload custody unavailable", ErrProducer)
	}
	w := &nativeHeldWorkload{origin: origin, ownerCurrent: ownerCurrent}
	if err := validateHeldWorkloadMetadata(w); err != nil || !w.Current() {
		w.revoked.Store(true)
		return nil, fmt.Errorf("%w: native workload metadata incomplete", ErrProducer)
	}
	return w, nil
}

func (w *nativeHeldWorkload) ResourceID() string { return w.origin.ResourceID() }
func (w *nativeHeldWorkload) DomainID() string   { return w.origin.DomainID() }
func (w *nativeHeldWorkload) PolicyDigest() string {
	return w.origin.PolicyDigest()
}
func (w *nativeHeldWorkload) RuntimeIncarnation() cihealth.StockRunnerIncarnation {
	return cihealth.StockRunnerIncarnation{
		PeerFingerprint:   w.origin.PeerFingerprint(),
		Member:            w.origin.Member(),
		Project:           w.origin.Project(),
		InstanceName:      w.origin.InstanceName(),
		UUID:              w.origin.ResourceID(),
		Generation:        w.origin.Generation(),
		BootID:            w.origin.BootID(),
		ProcessStartTicks: w.origin.StartTicks(),
		StartedAt:         w.origin.InstanceStartedAt(),
	}
}
func (w *nativeHeldWorkload) InstanceCreatedAt() time.Time    { return w.origin.InstanceCreatedAt() }
func (w *nativeHeldWorkload) AllocationObservedAt() time.Time { return w.origin.AllocationObservedAt() }
func (w *nativeHeldWorkload) CgroupIdentity() (uint64, uint64) {
	return w.origin.CgroupIdentity()
}
func (w *nativeHeldWorkload) Current() bool {
	if w == nil || w.revoked.Load() {
		return false
	}
	if w.ownerCurrent == nil || !w.ownerCurrent() || !w.origin.Current() {
		w.revoked.Store(true)
		return false
	}
	return true
}
func (w *nativeHeldWorkload) OpenWorkload(ctx context.Context) (int, *os.File, error) {
	if !w.Current() {
		return 0, nil, ErrProducer
	}
	pid, file, err := w.origin.OpenWorkload(ctx)
	if err != nil {
		w.revoked.Store(true)
		return 0, nil, ErrProducer
	}
	if !w.Current() {
		_ = file.Close()
		return 0, nil, ErrProducer
	}
	return pid, file, nil
}

type counterRegistrationHandle interface {
	Current() bool
	Revoke()
	Facts() (admission.NativeCounterRegistrationFacts, bool)
	BindActive(receipt demandrepair.ActiveRunnerAssignment) (admission.NativeCounterAssignment, bool)
}

var _ counterRegistrationHandle = admission.NativeCounterRegistration{}

// OriginalCustody binds one held kernel workload capability to one original
// protected GARM runner registration in the admission ledger. It proves local
// physical workload identity before opening the ledger registration, holds the
// duplicated cgroup v2 directory descriptor through the sample window, and
// drives both Dossier.Current and registration revocation from the same
// permanently latched custody state.
type OriginalCustody struct {
	mu       sync.Mutex
	ctx      context.Context
	workload HeldWorkload
	reg      admission.NativeCounterRegistration
	regCheck counterRegistrationHandle
	facts    admission.NativeCounterRegistrationFacts

	runtime   cihealth.StockRunnerIncarnation
	createdAt time.Time
	allocAt   time.Time
	initPID   int
	cgroup    *os.File
	dev, ino  uint64
	bootBytes [16]byte
	disk      DiskCustody

	revoked bool
	closed  bool
}

// EstablishOriginalCustody proves the held kernel workload against the local
// host first (boot ID, init start ticks, non-root cgroup v2 directory, and
// init membership), then binds it to the original protected JIT runner row in
// the admission ledger. Any inconsistency refuses closed without leaving an
// active registration or leaked descriptor behind.
func EstablishOriginalCustody(ctx context.Context, workload HeldWorkload, store *admission.SQLiteStore,
	permit string, source *demandrepair.CIHealthSource) (*OriginalCustody, error) {
	return establishOriginalCustody(ctx, workload, store, permit, source, 0)
}

// EstablishOriginalCheckRunCustody is the opt-in Check Run variant of
// EstablishOriginalCustody for an independently pinned pre-step Worker Check Run.
func EstablishOriginalCheckRunCustody(ctx context.Context, workload HeldWorkload, store *admission.SQLiteStore,
	permit string, source *demandrepair.CIHealthSource, checkRunID int64) (*OriginalCustody, error) {
	if checkRunID <= 0 {
		return nil, fmt.Errorf("%w: invalid check run id", ErrProducer)
	}
	return establishOriginalCustody(ctx, workload, store, permit, source, checkRunID)
}

func establishOriginalCustody(ctx context.Context, workload HeldWorkload, store *admission.SQLiteStore,
	permit string, source *demandrepair.CIHealthSource, checkRunID int64) (*OriginalCustody, error) {
	if store == nil || source == nil {
		return nil, fmt.Errorf("%w: original custody inputs incomplete", ErrProducer)
	}
	return establishOriginalCustodyWithOpener(ctx, workload, permit, func(openCtx context.Context, p, resourceID string) (admission.NativeCounterRegistration, counterRegistrationHandle, error) {
		var reg admission.NativeCounterRegistration
		var err error
		if checkRunID == 0 {
			reg, err = store.OpenNativeCounterRegistration(openCtx, p, resourceID, source)
		} else {
			reg, err = store.OpenNativeCounterCheckRunRegistration(openCtx, p, resourceID, source, checkRunID)
		}
		if err != nil {
			return admission.NativeCounterRegistration{}, nil, err
		}
		return reg, reg, nil
	})
}

type counterRegistrationOpener func(ctx context.Context, permit, resourceID string) (admission.NativeCounterRegistration, counterRegistrationHandle, error)

func establishOriginalCustodyWithOpener(ctx context.Context, workload HeldWorkload, permit string,
	openReg counterRegistrationOpener) (*OriginalCustody, error) {
	if workload == nil || permit == "" || openReg == nil || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: original custody inputs incomplete", ErrProducer)
	}
	if !workload.Current() {
		return nil, fmt.Errorf("%w: held workload custody not current", ErrProducer)
	}
	if err := validateHeldWorkloadMetadata(workload); err != nil {
		return nil, err
	}
	runtime := workload.RuntimeIncarnation()
	runtime.StartedAt = runtime.StartedAt.UTC()
	createdAt := workload.InstanceCreatedAt().UTC()
	allocAt := workload.AllocationObservedAt().UTC()
	bootBytes, ok := parseBootUUIDBytes(runtime.BootID)
	if !ok {
		return nil, fmt.Errorf("%w: invalid workload boot id", ErrProducer)
	}
	wantDev, wantIno := workload.CgroupIdentity()
	if wantIno == 0 {
		return nil, fmt.Errorf("%w: workload cgroup identity missing", ErrProducer)
	}

	initPID, cgroup, err := workload.OpenWorkload(ctx)
	if err != nil || cgroup == nil || initPID <= 1 {
		if cgroup != nil {
			_ = cgroup.Close()
		}
		return nil, fmt.Errorf("%w: workload descriptor unavailable", ErrProducer)
	}
	keepFile := false
	defer func() {
		if !keepFile {
			_ = cgroup.Close()
		}
	}()

	// Prove local physical workload identity before opening the ledger registration.
	boot, err := bootIDReader()
	if err != nil || boot == "" || boot != runtime.BootID {
		return nil, fmt.Errorf("%w: host boot ID does not confirm the workload epoch", ErrProducer)
	}
	ticks, err := ticksReader(initPID)
	if err != nil || ticks == 0 || ticks != runtime.ProcessStartTicks {
		return nil, fmt.Errorf("%w: workload init process start ticks do not confirm the epoch", ErrProducer)
	}
	dev, ino, err := cgroupConfirmer(cgroup, initPID)
	if err != nil || dev != wantDev || ino != wantIno {
		return nil, fmt.Errorf("%w: held cgroup does not match proven workload identity", ErrProducer)
	}
	if !workload.Current() || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: held workload custody lost before registration", ErrProducer)
	}

	reg, regCheck, err := openReg(ctx, permit, workload.ResourceID())
	if err != nil || regCheck == nil {
		return nil, fmt.Errorf("%w: original runner registration unavailable", ErrProducer)
	}
	keepReg := false
	defer func() {
		if !keepReg {
			regCheck.Revoke()
		}
	}()

	facts, ok := regCheck.Facts()
	if !ok || facts.PermitID != permit || facts.ResourceID != workload.ResourceID() ||
		facts.DomainID != workload.DomainID() || facts.PolicyDigest != workload.PolicyDigest() ||
		facts.InstanceName != runtime.InstanceName || facts.Row.AgentID <= 0 {
		return nil, fmt.Errorf("%w: original runner registration does not match proven workload", ErrProducer)
	}
	if !workload.Current() || !regCheck.Current() || !cgroupAliveChecker(cgroup, dev, ino) || !freshProbeActive(ctx, time.Now()) {
		return nil, fmt.Errorf("%w: custody lost during original handoff", ErrProducer)
	}

	keepFile = true
	keepReg = true
	return &OriginalCustody{
		ctx:       ctx,
		workload:  workload,
		reg:       reg,
		regCheck:  regCheck,
		facts:     facts,
		runtime:   runtime,
		createdAt: createdAt,
		allocAt:   allocAt,
		initPID:   initPID,
		cgroup:    cgroup,
		dev:       dev,
		ino:       ino,
		bootBytes: bootBytes,
		disk:      workloadDiskCustody(workload),
	}, nil
}

func validateHeldWorkloadMetadata(w HeldWorkload) error {
	if w == nil || w.ResourceID() == "" || w.DomainID() == "" || w.PolicyDigest() == "" {
		return fmt.Errorf("%w: held workload scope incomplete", ErrProducer)
	}
	r := w.RuntimeIncarnation()
	if r.PeerFingerprint == "" || r.Member == "" || r.Project == "" || r.InstanceName == "" ||
		r.UUID == "" || r.UUID != w.ResourceID() || r.Generation == "" || r.BootID == "" ||
		r.ProcessStartTicks == 0 || r.StartedAt.IsZero() {
		return fmt.Errorf("%w: held workload incarnation incomplete", ErrProducer)
	}
	createdAt := w.InstanceCreatedAt().UTC()
	allocAt := w.AllocationObservedAt().UTC()
	now := time.Now().UTC()
	if createdAt.IsZero() || allocAt.IsZero() || createdAt.After(r.StartedAt.UTC()) ||
		allocAt.Before(createdAt) || allocAt.After(now) {
		return fmt.Errorf("%w: held workload allocation evidence incoherent", ErrProducer)
	}
	if _, ino := w.CgroupIdentity(); ino == 0 {
		return fmt.Errorf("%w: held workload cgroup identity missing", ErrProducer)
	}
	return nil
}

// Current revalidates owner/kernel workload custody, registration liveness,
// custody lifetime, and held descriptor continuity locally with no network I/O
// or store access. The first observed failure permanently latches revocation
// and revokes the bound NativeCounterRegistration.
func (c *OriginalCustody) Current() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.currentLocked()
}

func (c *OriginalCustody) revokeRegLocked() {
	if c.regCheck != nil {
		c.regCheck.Revoke()
	}
	c.reg.Revoke()
}

func (c *OriginalCustody) currentLocked() bool {
	if c.revoked || c.closed || c.cgroup == nil || c.workload == nil || c.regCheck == nil {
		return false
	}
	if !freshProbeActive(c.ctx, time.Now()) || !c.workload.Current() || !c.regCheck.Current() ||
		!cgroupAliveChecker(c.cgroup, c.dev, c.ino) {
		c.revoked = true
		c.revokeRegLocked()
		return false
	}
	return true
}

// Revoke permanently latches custody closed and revokes the original
// NativeCounterRegistration so neither active assignment nor typed completion
// can proceed after custody loss.
func (c *OriginalCustody) Revoke() {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked = true
	c.revokeRegLocked()
}

// Close permanently revokes custody and registration and releases the held
// duplicated workload cgroup descriptor.
func (c *OriginalCustody) Close() error {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	c.revoked = true
	c.closed = true
	c.revokeRegLocked()
	file := c.cgroup
	c.cgroup = nil
	c.mu.Unlock()
	if file != nil {
		return file.Close()
	}
	return nil
}

// Registration returns the bound NativeCounterRegistration driven by this
// custody handle's revocation lifecycle.
func (c *OriginalCustody) Registration() admission.NativeCounterRegistration {
	if c == nil {
		return admission.NativeCounterRegistration{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.reg
}

// Facts returns the immutable original ledger registration facts while custody
// remains current.
func (c *OriginalCustody) Facts() (admission.NativeCounterRegistrationFacts, bool) {
	if c == nil {
		return admission.NativeCounterRegistrationFacts{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLocked() {
		return admission.NativeCounterRegistrationFacts{}, false
	}
	return c.facts, true
}

// Runtime returns the proven immutable workload incarnation.
func (c *OriginalCustody) Runtime() cihealth.StockRunnerIncarnation {
	if c == nil {
		return cihealth.StockRunnerIncarnation{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.runtime
}

// OriginalResourceID returns the proven original protected CREATE resource UUID.
func (c *OriginalCustody) OriginalResourceID() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.facts.ResourceID
}

// DossierFor constructs a jobcounters.Dossier bound to this proven custody
// handle for one exact enrolled GitHub job. Dossier.Current is driven directly
// by OriginalCustody.Current, and Dossier.Cgroup is the held descriptor owned
// by OriginalCustody until Close.
func (c *OriginalCustody) DossierFor(job cihealth.JobKey) (Dossier, error) {
	if c == nil {
		return Dossier{}, fmt.Errorf("%w: original custody missing", ErrProducer)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentLocked() {
		return Dossier{}, fmt.Errorf("%w: original custody revoked or closed", ErrProducer)
	}
	return c.dossierForLocked(job)
}

func (c *OriginalCustody) dossierForLocked(job cihealth.JobKey) (Dossier, error) {
	if job.Attempt.Source == "" || job.Attempt.RepositoryID <= 0 || job.Attempt.WorkflowID <= 0 ||
		job.Attempt.RunID <= 0 || job.Attempt.Attempt <= 0 || job.JobID <= 0 {
		return Dossier{}, fmt.Errorf("%w: exact numeric job identity incomplete", ErrProducer)
	}
	if job.Attempt.Source != c.facts.Enrolled.GitHubSource || job.Attempt.RepositoryID != c.facts.Enrolled.GitHubRepositoryID {
		return Dossier{}, fmt.Errorf("%w: job scope does not match original runner enrollment", ErrProducer)
	}
	var disk *DiskCustody
	if c.disk.Device != "" {
		bound := c.disk
		disk = &bound
	}
	return Dossier{
		Job:                  job,
		RunnerAgentID:        c.facts.Row.AgentID,
		Enrolled:             c.facts.Enrolled,
		Row:                  c.facts.Row,
		OriginalResourceID:   c.facts.ResourceID,
		Runtime:              c.runtime,
		InstanceCreatedAt:    c.createdAt,
		AllocationObservedAt: c.allocAt,
		InitPID:              c.initPID,
		Cgroup:               c.cgroup,
		Current:              c.Current,
		Disk:                 disk,
	}, nil
}

// OpenProducer opens a bounded Producer directly from this proven original
// workload custody for one exact enrolled GitHub job.
func (c *OriginalCustody) OpenProducer(ctx context.Context, job cihealth.JobKey) (*Producer, error) {
	d, err := c.DossierFor(job)
	if err != nil {
		return nil, err
	}
	p, err := Open(ctx, d)
	if err != nil {
		return nil, err
	}
	if !c.Current() {
		p.Revoke()
		return nil, fmt.Errorf("%w: original custody lost during producer open", ErrProducer)
	}
	return p, nil
}

func (c *OriginalCustody) bindActive(receipt demandrepair.ActiveRunnerAssignment) (admission.NativeCounterAssignment, bool) {
	if c == nil {
		return admission.NativeCounterAssignment{}, false
	}
	c.mu.Lock()
	if !c.currentLocked() {
		c.mu.Unlock()
		return admission.NativeCounterAssignment{}, false
	}
	reg := c.regCheck
	c.mu.Unlock()
	bound, ok := reg.BindActive(receipt)
	if !ok {
		// If the registration revoked due to a conflicting job, propagate it.
		_ = c.Current()
		return admission.NativeCounterAssignment{}, false
	}
	if !c.Current() {
		return admission.NativeCounterAssignment{}, false
	}
	return bound, true
}

func (c *OriginalCustody) kernelKeyLocked() provisionalKernelKey {
	return provisionalKernelKey{
		bootID:     c.bootBytes,
		initPID:    c.initPID,
		startTicks: c.runtime.ProcessStartTicks,
		cgroupDev:  c.dev,
		cgroupIno:  c.ino,
		device:     c.disk.Device,
	}
}

func parseBootUUIDBytes(s string) ([16]byte, bool) {
	var out [16]byte
	if len(s) != 36 {
		return out, false
	}
	for _, idx := range [...]int{8, 13, 18, 23} {
		if s[idx] != '-' {
			return out, false
		}
	}
	clean := strings.ReplaceAll(s, "-", "")
	if len(clean) != 32 {
		return out, false
	}
	n, err := hex.Decode(out[:], []byte(clean))
	if err != nil || n != 16 || out == ([16]byte{}) {
		return [16]byte{}, false
	}
	return out, true
}
