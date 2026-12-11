//go:build linux

package jobcounters

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"golang.org/x/sys/unix"
)

// ErrProducer marks a refusal by the installed provider-local custody
// producer. It is a fail-closed verdict: the exact missing evidence is
// reported through the wrapped detail and the collector's omission reasons,
// never through a partial or inferred measurement.
var ErrProducer = errors.New("exact job custody producer unavailable")

const (
	hostBootIDPath = "/proc/sys/kernel/random/boot_id"
	procStatPath   = "/proc/%d/stat"
)

// Dossier is the trusted provider boundary's positive identification of one
// exact job's workload. Every member must have been independently established
// by the boundary before Open: the original GARM allocation and runner
// registration, the immutable Incus daemon/project/instance incarnation, the
// workload init process and its cgroup. Open does not take the dossier on
// faith: it re-reads the host boot ID, the init process start ticks and the
// held cgroup's membership, and refuses any inconsistency. A name, PID, path,
// inode, timestamp match or GitHub completion alone is never accepted here.
type Dossier struct {
	// Job is the exact enrolled numeric GitHub source/repository/workflow/
	// run/attempt/job identity.
	Job cihealth.JobKey
	// RunnerAgentID is the positive numeric GitHub runner registration
	// assigned to this exact job.
	RunnerAgentID int64
	// Enrolled is the separately approved exact source/repository to
	// GARM source/controller/repository/pool/provider enrollment.
	Enrolled cihealth.EnrolledRowScope
	// Row is the exact authenticated GARM row observation for the original
	// running registration.
	Row cihealth.StockRowEvidence
	// OriginalResourceID is the exact protected CREATE resource key already
	// retained by the trusted provider. It is not inferred from names or row
	// IDs. Required for a typed native completion, not legacy collection.
	OriginalResourceID string
	// Runtime is the immutable Incus incarnation: daemon peer, member,
	// project, instance name, volatile UUID, generation, boot ID and the
	// workload init process start ticks.
	Runtime cihealth.StockRunnerIncarnation
	// InstanceCreatedAt is the immutable instance creation time reported by
	// the authenticated daemon; AllocationObservedAt is when the original
	// allocation was positively verified.
	InstanceCreatedAt    time.Time
	AllocationObservedAt time.Time
	// InitPID is the workload init process on this host, used only to
	// re-confirm the process epoch and cgroup membership. It is never
	// published.
	InitPID int
	// Cgroup is the already-opened workload cgroup v2 directory descriptor
	// held from the trusted provider boundary. The producer keeps it for the
	// whole custody window; a path is never accepted.
	Cgroup *os.File
	// Current is the boundary's local custody revalidation: the original
	// binding is retained, no replacement incarnation or same-name runner was
	// substituted, and exclusive assignment still holds. It must not perform
	// network I/O and must never enter a store.
	Current func() bool
	// Disk optionally binds this exact runner incarnation to its own block
	// device and occupied-volume reader. Nil leaves per-job disk unmeasured.
	Disk *DiskCustody
}

// Producer is the installed provider-local exact-job counter producer. It
// holds the workload cgroup descriptor, maintains the revocable exclusive
// lease, captures bounded samples while the job runs, and serves the retained
// window only to the bounded collector after the exact completed execution is
// joined. It is advisory display evidence only: nothing here authorizes
// sizing, enforcement, dispatch, teardown or any capacity operation.
type Producer struct {
	mu sync.Mutex

	job                cihealth.JobKey
	agent              int64
	enrolled           cihealth.EnrolledRowScope
	row                cihealth.StockRowEvidence
	runtime            cihealth.StockRunnerIncarnation
	createdAt          time.Time
	allocAt            time.Time
	originalResourceID string
	placement          cihealth.ExecutionPlacement

	cgroup    *os.File
	initPID   int
	bootID    string
	startTick uint64
	dev, ino  uint64
	disk      DiskCustody

	digest string
	lease  lease
	// Local owner custody for fresh reads. Never serialize this or compare
	// it with reported GitHub timestamps or the legacy wall-clock lease.
	freshOpenedAt time.Time
	session       *captureSession
	boundary      func() bool
	// through is the instant through which exclusive assignment has been
	// positively confirmed. It advances only to a successfully captured
	// point's completion time, never past the read being bracketed.
	through time.Time

	initial           cihealth.StockJobResourceBinding
	closing           *cihealth.StockJobResourceBinding
	execution         *cihealth.StockJobExecutionObservation
	completionCurrent func() bool

	closed  bool
	stopped bool
}

// Open positively confirms the dossier against the host and installs custody.
// The exact job need not have started yet: the initial bracket is observed
// now, so the job must start within one cadence gap of Open for the window to
// bracket it. Every inconsistency refuses closed with the exact missing
// evidence; no field is inferred or defaulted.
func Open(ctx context.Context, d Dossier) (*Producer, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("%w: canceled before custody", ErrProducer)
	}
	p := &Producer{
		job: d.Job, agent: d.RunnerAgentID, enrolled: d.Enrolled, row: d.Row,
		runtime: d.Runtime, createdAt: d.InstanceCreatedAt.UTC(), allocAt: d.AllocationObservedAt.UTC(),
		cgroup: d.Cgroup, initPID: d.InitPID, boundary: d.Current, originalResourceID: d.OriginalResourceID,
	}
	if d.Disk != nil {
		p.disk = *d.Disk
	}
	if err := p.confirmIdentity(); err != nil {
		return nil, err
	}
	opened := time.Now()
	if !freshProbeActive(ctx, opened) {
		return nil, fmt.Errorf("%w: custody establishment expired", ErrProducer)
	}
	p.freshOpenedAt = opened
	now := opened.UTC()
	p.lease = lease{
		job: p.job, runnerID: p.agent,
		origin: p.digest, scope: scopeDigest(p.enrolled), epoch: p.bootID + "/" + strconv.FormatUint(p.startTick, 10),
		device: p.disk.Device, dev: p.dev, ino: p.ino,
		notBefore: now, expires: now.Add(cihealth.MaxJobResourceWindow),
	}
	p.session = &captureSession{initial: p.lease, current: p.attest}
	p.through = p.lease.notBefore
	p.initial = cihealth.StockJobResourceBinding{
		Job: p.job, RunnerIncarnation: p.digest, RunnerAgentID: p.agent,
		StockSourceID: p.row.SourceIdentity, StockInstanceUUID: p.row.RowID, StockPoolUUID: p.row.PoolID,
		Runtime: p.runtime, ObservedAt: now, State: cihealth.StockRunnerObservedRunning,
	}
	return p, nil
}

// openFromProvisional builds a Producer whose opening bracket was positively
// captured in a pre-assignment provisional ring before job start, and seeds
// any validated in-window points already captured before numeric job identity
// arrived. It never backdates a lease or synthesizes missing points.
func openFromProvisional(ctx context.Context, d Dossier, openPt provisionalRingPoint, inWindow []Point) (*Producer, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, fmt.Errorf("%w: canceled before custody", ErrProducer)
	}
	if !monotonicProvisionalTime(openPt.localAfter) || openPt.point.After.IsZero() || len(inWindow) > maxPoints {
		return nil, fmt.Errorf("%w: provisional opening bracket invalid", ErrProducer)
	}
	p := &Producer{
		job: d.Job, agent: d.RunnerAgentID, enrolled: d.Enrolled, row: d.Row,
		runtime: d.Runtime, createdAt: d.InstanceCreatedAt.UTC(), allocAt: d.AllocationObservedAt.UTC(),
		cgroup: d.Cgroup, initPID: d.InitPID, boundary: d.Current, originalResourceID: d.OriginalResourceID,
	}
	if d.Disk != nil {
		p.disk = *d.Disk
	}
	if err := p.confirmIdentity(); err != nil {
		return nil, err
	}
	if openPt.point.CgroupDev != p.dev || openPt.point.CgroupIno != p.ino || openPt.point.Device != p.disk.Device ||
		p.disk.Device == "" && (openPt.point.DiskReadBytes != nil || openPt.point.DiskWriteBytes != nil || openPt.point.DiskUsedBytes != nil) ||
		p.disk.Device != "" && openPt.point.DiskUsedBytes == nil {
		return nil, fmt.Errorf("%w: provisional opening bracket cgroup or disk mismatch", ErrProducer)
	}
	nowMonotonic := time.Now()
	if !freshProbeActive(ctx, nowMonotonic) {
		return nil, fmt.Errorf("%w: custody establishment expired", ErrProducer)
	}
	nowUTC := nowMonotonic.UTC()
	openUTC := openPt.point.After.UTC()
	if openUTC.After(nowUTC) {
		return nil, fmt.Errorf("%w: provisional opening bracket in the future", ErrProducer)
	}
	if elapsed := nowMonotonic.Sub(openPt.localAfter); elapsed < 0 || elapsed >= cihealth.MaxJobResourceWindow {
		return nil, fmt.Errorf("%w: provisional opening bracket expired", ErrProducer)
	}
	p.freshOpenedAt = openPt.localAfter
	p.lease = lease{
		job: p.job, runnerID: p.agent,
		origin: p.digest, scope: scopeDigest(p.enrolled), epoch: p.bootID + "/" + strconv.FormatUint(p.startTick, 10),
		device: p.disk.Device, dev: p.dev, ino: p.ino,
		notBefore: openUTC, expires: openUTC.Add(cihealth.MaxJobResourceWindow),
	}
	p.session = &captureSession{initial: p.lease, current: p.attest}
	p.through = p.lease.notBefore
	p.initial = cihealth.StockJobResourceBinding{
		Job: p.job, RunnerIncarnation: p.digest, RunnerAgentID: p.agent,
		StockSourceID: p.row.SourceIdentity, StockInstanceUUID: p.row.RowID, StockPoolUUID: p.row.PoolID,
		Runtime: p.runtime, ObservedAt: openUTC, State: cihealth.StockRunnerObservedRunning,
	}
	if len(inWindow) > 0 {
		var prevCPU, prevRead, prevWrite uint64
		hasCPU, hasRead, hasWrite := false, false, false
		if openPt.point.CPUNanos != nil {
			prevCPU, hasCPU = *openPt.point.CPUNanos, true
		}
		if openPt.point.DiskReadBytes != nil {
			prevRead, hasRead = *openPt.point.DiskReadBytes, true
		}
		if openPt.point.DiskWriteBytes != nil {
			prevWrite, hasWrite = *openPt.point.DiskWriteBytes, true
		}
		p.session.points = make([]Point, 0, len(inWindow))
		for _, pt := range inWindow {
			if pt.CgroupDev != p.dev || pt.CgroupIno != p.ino || pt.Device != p.lease.device ||
				p.lease.device == "" && (pt.DiskReadBytes != nil || pt.DiskWriteBytes != nil || pt.DiskUsedBytes != nil) ||
				p.lease.device != "" && pt.DiskUsedBytes == nil ||
				pt.Before.IsZero() || pt.After.Before(pt.Before) || pt.After.After(nowUTC) ||
				pt.Before.Before(openUTC) || pt.After.After(p.lease.expires) ||
				pt.After.Sub(pt.Before) > cihealth.MaxJobResourceGap ||
				(!p.session.last.IsZero() && !pt.Before.After(p.session.last)) ||
				(pt.CPUNanos == nil && pt.MemoryBytes == nil && pt.DiskReadBytes == nil && pt.DiskWriteBytes == nil && pt.DiskUsedBytes == nil) {
				return nil, fmt.Errorf("%w: provisional in-window point invalid", ErrProducer)
			}
			if pt.CPUNanos != nil {
				if hasCPU && *pt.CPUNanos < prevCPU {
					return nil, fmt.Errorf("%w: provisional CPU counter reset", ErrProducer)
				}
				prevCPU, hasCPU = *pt.CPUNanos, true
			}
			if pt.DiskReadBytes != nil {
				if hasRead && *pt.DiskReadBytes < prevRead {
					return nil, fmt.Errorf("%w: provisional disk read counter reset", ErrProducer)
				}
				prevRead, hasRead = *pt.DiskReadBytes, true
			}
			if pt.DiskWriteBytes != nil {
				if hasWrite && *pt.DiskWriteBytes < prevWrite {
					return nil, fmt.Errorf("%w: provisional disk write counter reset", ErrProducer)
				}
				prevWrite, hasWrite = *pt.DiskWriteBytes, true
			}
			cloned := clonePoint(pt)
			p.session.points = append(p.session.points, cloned)
			p.session.last = cloned.After
			p.through = cloned.After
		}
	}
	if _, ok := p.attest(); !ok {
		p.Revoke()
		return nil, fmt.Errorf("%w: custody lost during provisional promotion", ErrProducer)
	}
	return p, nil
}

// confirmIdentity re-reads the host evidence and requires the dossier to
// match it exactly. This is the positive identification step: the supplied
// epoch, workload process and cgroup are verified, not trusted.
func (p *Producer) confirmIdentity() error {
	if p.job.Attempt.Source == "" || p.job.Attempt.RepositoryID <= 0 || p.job.Attempt.WorkflowID <= 0 ||
		p.job.Attempt.RunID <= 0 || p.job.Attempt.Attempt <= 0 || p.job.JobID <= 0 {
		return fmt.Errorf("%w: exact numeric job identity incomplete", ErrProducer)
	}
	if p.agent <= 0 || p.row.AgentID != p.agent {
		return fmt.Errorf("%w: runner registration does not match the exact job", ErrProducer)
	}
	if p.enrolled.GitHubSource != p.job.Attempt.Source || p.enrolled.GitHubRepositoryID != p.job.Attempt.RepositoryID ||
		p.enrolled.SourceIdentity != p.row.SourceIdentity || p.enrolled.ControllerID != p.row.ControllerID ||
		p.enrolled.RepositoryID != p.row.RepositoryID || p.enrolled.PoolID != p.row.PoolID ||
		p.enrolled.ProviderName != p.row.ProviderName || p.enrolled.OwnershipFingerprint != p.row.OwnershipFingerprint {
		return fmt.Errorf("%w: enrollment does not match the exact GARM row", ErrProducer)
	}
	r := p.runtime
	if r.PeerFingerprint == "" || r.Member == "" || r.Project == "" || r.InstanceName == "" ||
		r.UUID == "" || r.Generation == "" || r.BootID == "" || r.ProcessStartTicks == 0 || r.StartedAt.IsZero() {
		return fmt.Errorf("%w: immutable incarnation incomplete", ErrProducer)
	}
	if p.createdAt.IsZero() || p.createdAt.After(r.StartedAt.UTC()) ||
		p.allocAt.Before(p.createdAt) || p.allocAt.After(time.Now().UTC()) {
		return fmt.Errorf("%w: original allocation evidence incoherent", ErrProducer)
	}
	if p.cgroup == nil || p.initPID <= 1 || p.boundary == nil {
		return fmt.Errorf("%w: workload cgroup, init process or custody hook missing", ErrProducer)
	}
	boot, err := bootIDReader()
	if err != nil || boot == "" || boot != r.BootID {
		return fmt.Errorf("%w: host boot ID does not confirm the workload epoch", ErrProducer)
	}
	ticks, err := ticksReader(p.initPID)
	if err != nil || ticks == 0 || ticks != r.ProcessStartTicks {
		return fmt.Errorf("%w: workload init process start ticks do not confirm the epoch", ErrProducer)
	}
	dev, ino, err := p.confirmCgroup()
	if err != nil {
		return err
	}
	if p.disk.Device != "" || p.disk.UsedBytes != nil {
		if !p.disk.valid() {
			return fmt.Errorf("%w: disk custody binding incomplete", ErrProducer)
		}
		if _, err := p.disk.readUsed(); err != nil {
			return fmt.Errorf("%w: disk occupied-volume reading unavailable", ErrProducer)
		}
	}
	p.bootID, p.startTick, p.dev, p.ino = boot, ticks, dev, ino
	p.digest = runnerDigest(p.runtime, p.row)
	return nil
}

// DiskQualified reports whether this producer positively bound an exact
// block device and occupied-volume reader for the workload incarnation.
func (p *Producer) DiskQualified() bool {
	return p != nil && p.lease.device != ""
}

// confirmCgroup stats the held descriptor, requires a non-root cgroup v2
// directory, and confirms the workload init is actually a member. The
// descriptor identity is pinned for the whole custody window.
func (p *Producer) confirmCgroup() (uint64, uint64, error) {
	return cgroupConfirmer(p.cgroup, p.initPID)
}

func confirmHeldCgroup(cgroup *os.File, initPID int) (uint64, uint64, error) {
	if cgroup == nil || initPID <= 1 {
		return 0, 0, fmt.Errorf("%w: workload cgroup descriptor unusable", ErrProducer)
	}
	raw, err := cgroup.SyscallConn()
	if err != nil {
		return 0, 0, fmt.Errorf("%w: workload cgroup descriptor unusable", ErrProducer)
	}
	var dev, ino uint64
	var member bool
	var inner error
	err = raw.Control(func(fd uintptr) {
		dir := int(fd)
		var fs unix.Statfs_t
		var st, parent unix.Stat_t
		if unix.Fstatfs(dir, &fs) != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC ||
			unix.Fstat(dir, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR ||
			unix.Fstatat(dir, "..", &parent, unix.AT_SYMLINK_NOFOLLOW) != nil ||
			st.Dev != parent.Dev || st.Ino == parent.Ino || st.Nlink == 0 {
			inner = fmt.Errorf("%w: held descriptor is not a non-root cgroup v2 directory", ErrProducer)
			return
		}
		dev, ino = uint64(st.Dev), st.Ino
		procs, err := unix.Openat(dir, "cgroup.procs", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
		if err != nil {
			inner = fmt.Errorf("%w: workload cgroup membership unreadable", ErrProducer)
			return
		}
		// Close through the *os.File so its finalizer is cleared; a raw close
		// would leave the finalizer to double-close whatever later reuses the
		// descriptor number.
		procsFile := os.NewFile(uintptr(procs), "cgroup.procs")
		data, err := io.ReadAll(io.LimitReader(procsFile, limit))
		procsFile.Close()
		if err != nil {
			inner = fmt.Errorf("%w: workload cgroup membership unreadable", ErrProducer)
			return
		}
		for line := range strings.SplitSeq(strings.TrimSpace(string(data)), "\n") {
			if pid, err := strconv.Atoi(line); err == nil && pid == initPID {
				member = true
			}
		}
	})
	if err != nil || inner != nil {
		return 0, 0, fmt.Errorf("%w: workload cgroup confirmation failed", ErrProducer)
	}
	if !member {
		return 0, 0, fmt.Errorf("%w: workload init is not a member of the held cgroup", ErrProducer)
	}
	return dev, ino, nil
}

func checkHeldCgroupAlive(cgroup *os.File, dev, ino uint64) bool {
	if cgroup == nil {
		return false
	}
	raw, err := cgroup.SyscallConn()
	if err != nil {
		return false
	}
	var matched bool
	err = raw.Control(func(fd uintptr) {
		var st unix.Stat_t
		matched = unix.Fstat(int(fd), &st) == nil && st.Nlink != 0 && uint64(st.Dev) == dev && st.Ino == ino
	})
	return err == nil && matched
}

// attest revalidates provenance, lease and epoch around every read. The epoch
// and cgroup checks are re-read from the host each time; the boundary hook
// re-confirms the retained original binding and exclusive assignment. Any
// drift latches revocation inside the custody session.
func (p *Producer) attest() (attestation, bool) {
	var none attestation
	if p.boundary == nil || !p.boundary() {
		return none, false
	}
	if p.stopped {
		// The workload init has exited with positive stopped evidence; the
		// epoch was proven at every capture. Only the host boot and the
		// retained binding still constrain custody.
		if boot, err := bootIDReader(); err != nil || boot != p.bootID {
			return none, false
		}
		return attestation{p.lease, p.through}, true
	}
	if boot, err := bootIDReader(); err != nil || boot != p.bootID {
		return none, false
	}
	if ticks, err := ticksReader(p.initPID); err != nil || ticks != p.startTick {
		return none, false
	}
	if !cgroupAliveChecker(p.cgroup, p.dev, p.ino) {
		return none, false
	}
	return attestation{p.lease, p.through}, true
}

// Sample captures one bounded bracketed observation of the workload cgroup.
// Provenance, lease and epoch are revalidated immediately before and after
// the read; a revocation or epoch/cgroup change fails closed and latches.
func (p *Producer) Sample(ctx context.Context) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.session == nil {
		return fmt.Errorf("%w: custody is closed", ErrProducer)
	}
	return p.session.record(ctx, func(device string) (Point, error) {
		if device != p.disk.Device {
			return Point{}, ErrUnverified
		}
		point, err := captureDisk(ctx, p.cgroup, p.disk)
		if err == nil {
			// Exclusive assignment was positively held through this captured
			// point; advance the lease horizon to its completion time.
			p.through = point.After
		}
		return point, err
	})
}

// Run captures bounded samples at the given cadence until cancellation, lease
// expiry or the sample bound. The first capture failure stops the loop; the
// custody session latches the revocation so no later read can publish.
func (p *Producer) Run(ctx context.Context, interval time.Duration) error {
	if interval <= 0 || interval > cihealth.MaxJobResourceGap {
		return fmt.Errorf("%w: invalid sample cadence", ErrProducer)
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		if err := p.Sample(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

// Close joins the retained window to the exact completed execution and
// records the closing bracket. The execution must be the independently
// verified completion of this exact job on this exact runner registration.
// A nil teardown observes the still-running incarnation; a positive teardown
// time records the exact stopped evidence. Close must happen within one
// cadence gap of the job end for the window to bracket it.
func (p *Producer) Close(execution cihealth.StockJobExecutionObservation, teardown *time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.closeLocked(execution, teardown, nil)
}

// CloseFromOriginalRegistration closes only a still-attested live bracket,
// joining the sealed GitHub completion to the producer's original protected
// resource. The initial ledger read is deliberately outside the producer lock.
// The later receipt checks are local-only and never consult the store.
//
// Close and any subsequent collection and publication must finish under the
// same still-live caller context. Do not close in a short-lived request and
// enqueue collection after it returns. The typed window remains bounded by
// the original registration, the receipt's existing 30-second maximum from
// the oldest authenticated GitHub observation, and the provider's independent
// custody deadlines. This method does not renew any of those limits.
func (p *Producer) CloseFromOriginalRegistration(ctx context.Context, store *admission.SQLiteStore,
	registration admission.NativeCounterRegistration, receipt demandrepair.ExactJobCompletion) error {
	if p == nil || store == nil || p.originalResourceID == "" || !freshProbeActive(ctx, time.Now()) {
		return ErrUnverified
	}
	completion, err := store.JoinCounterCompletion(ctx, registration, receipt)
	if err != nil {
		return ErrUnverified
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	facts, ok := completion.Facts()
	if !ok || !p.matchesOriginalCompletion(facts) {
		return ErrUnverified
	}
	current := func() bool {
		f, ok := completion.Facts()
		return ok && f == facts && p.freshCustodyActive(ctx, time.Now())
	}
	reg, valid := registration.Facts()
	if !valid {
		return ErrUnverified
	}
	err = p.closeLocked(cihealth.StockJobExecutionObservation{
		Job: facts.Job, RunnerAgentID: facts.RunnerID, State: cihealth.StockJobObservedEnded,
		StartedAt: facts.StartedAt, EndedAt: facts.CompletedAt, ObservedAt: facts.ObservedAt,
	}, nil, current)
	if err == nil && reg.Placement.Valid() && reg.Placement.RunnerID == p.agent {
		p.placement = reg.Placement
	}
	return err
}

func (p *Producer) matchesOriginalCompletion(f admission.CompletedRunnerFacts) bool {
	return p.originalResourceID != "" && f.ResourceID == p.originalResourceID &&
		f.Job == p.job && f.RunnerID == p.agent && f.StockSourceID == p.row.SourceIdentity &&
		f.StockInstanceUUID == p.row.RowID && f.StockPoolUUID == p.row.PoolID
}

func (p *Producer) closeLocked(execution cihealth.StockJobExecutionObservation, teardown *time.Time, current func() bool) error {
	if current != nil && !current() {
		return ErrUnverified
	}
	if p.closed || p.session == nil {
		return fmt.Errorf("%w: custody already closed", ErrProducer)
	}
	if execution.Job != p.job || execution.RunnerAgentID != p.agent ||
		execution.State != cihealth.StockJobObservedEnded ||
		execution.StartedAt.IsZero() || !execution.EndedAt.After(execution.StartedAt) ||
		execution.EndedAt.After(execution.ObservedAt) ||
		execution.StartedAt.Before(p.lease.notBefore) || execution.EndedAt.After(p.lease.expires) {
		return fmt.Errorf("%w: completion does not join the exact leased job", ErrProducer)
	}
	if p.session.revoked {
		return fmt.Errorf("%w: custody was revoked during capture", ErrProducer)
	}
	now := time.Now().UTC()
	if now.Before(execution.EndedAt) || now.Sub(execution.EndedAt) > cihealth.MaxJobResourceGap {
		return fmt.Errorf("%w: closing bracket outside the completion cadence", ErrProducer)
	}
	closing := cihealth.StockJobResourceBinding{
		Job: p.job, RunnerIncarnation: p.digest, RunnerAgentID: p.agent,
		StockSourceID: p.row.SourceIdentity, StockInstanceUUID: p.row.RowID, StockPoolUUID: p.row.PoolID,
		Runtime: p.runtime, ObservedAt: now, State: cihealth.StockRunnerObservedRunning,
	}
	if teardown != nil {
		stop := teardown.UTC()
		if stop.Before(execution.StartedAt) || execution.EndedAt.After(stop) || stop.After(now) {
			return fmt.Errorf("%w: stopped evidence outside the exact execution", ErrProducer)
		}
		closing.State, closing.TeardownAt = cihealth.StockRunnerObservedStopped, stop
		p.stopped = true
	} else if _, ok := p.attest(); !ok {
		return fmt.Errorf("%w: closing bracket could not reconfirm the epoch", ErrProducer)
	}
	if current != nil && !current() {
		return ErrUnverified
	}
	exec := execution
	p.execution, p.closing, p.closed = &exec, &closing, true
	p.completionCurrent = current
	return nil
}

// ExactWindow is the producer's retained, revocable exact-job counter window.
// It is served only to the bounded collector; every point stays bound to the
// same job, incarnation and epoch, and Current revalidates provenance, lease
// and epoch locally around and before publication.
type ExactWindow struct {
	Placement cihealth.ExecutionPlacement
	Runtime   cihealth.StockRunnerIncarnation
	CreatedAt time.Time
	AllocAt   time.Time
	Initial   cihealth.StockJobResourceBinding
	Closing   cihealth.StockJobResourceBinding
	Execution cihealth.StockJobExecutionObservation
	// Row is the producer's retained original-allocation row identity. The
	// collector independently re-reads the row; the adapter admits the window
	// only when the fresh read's identity matches this retained one.
	Row     cihealth.StockRowEvidence
	MaxGap  time.Duration
	Count   int
	Read    func(ctx context.Context, i int) (cihealth.JobResourceSample, cihealth.StockRunnerIncarnation, error)
	Current func() bool
}

// ExactWindow returns the retained window after Close. Points outside the
// exact completed execution window are never served: a straddling or partial
// window contributes no samples rather than an estimated total.
func (p *Producer) ExactWindow() (ExactWindow, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.closed || p.session == nil || p.closing == nil || p.execution == nil ||
		p.completionCurrent != nil && !p.completionCurrent() {
		return ExactWindow{}, false
	}
	start, end := p.execution.StartedAt.UTC(), p.execution.EndedAt.UTC()
	points := make([]Point, 0, len(p.session.points))
	for _, pt := range p.session.points {
		if !pt.Before.Before(start) && !pt.After.After(end) {
			points = append(points, pt)
		}
	}
	exec := *p.execution
	window := ExactWindow{
		Placement: p.placement, Runtime: p.runtime, CreatedAt: p.createdAt, AllocAt: p.allocAt,
		Initial: p.initial, Closing: *p.closing, Execution: exec,
		Row: p.row, MaxGap: cihealth.MaxJobResourceGap, Count: len(points),
	}
	typed := p.completionCurrent != nil
	window.Read = func(ctx context.Context, i int) (cihealth.JobResourceSample, cihealth.StockRunnerIncarnation, error) {
		if ctx == nil || ctx.Err() != nil || i < 0 || i >= len(points) {
			return cihealth.JobResourceSample{}, cihealth.StockRunnerIncarnation{}, ErrUnverified
		}
		// A typed window may outlive the caller's reference to its original
		// context. Revalidate the receipt and physical custody here as well as
		// at publication; a previously issued reader is not durable authority.
		if typed {
			p.mu.Lock()
			defer p.mu.Unlock()
			if !freshProbeActive(ctx, time.Now()) || !p.retainedWindowCurrentLocked() {
				return cihealth.JobResourceSample{}, cihealth.StockRunnerIncarnation{}, ErrUnverified
			}
		}
		pt := points[i]
		sample := cihealth.JobResourceSample{
			Job: p.job, RunnerIncarnation: p.digest, At: pt.After,
			CPUTimeNanos: resourceValue(pt.CPUNanos), RAMBytes: resourceValue(pt.MemoryBytes),
			DiskReadBytes: resourceValue(pt.DiskReadBytes), DiskWriteBytes: resourceValue(pt.DiskWriteBytes),
			DiskUsedBytes: resourceValue(pt.DiskUsedBytes),
		}
		if typed && (!p.retainedWindowCurrentLocked() || !freshProbeActive(ctx, time.Now())) {
			return cihealth.JobResourceSample{}, cihealth.StockRunnerIncarnation{}, ErrUnverified
		}
		return sample, p.runtime, nil
	}
	window.Current = func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.retainedWindowCurrentLocked()
	}
	return window, true
}

// retainedWindowCurrentLocked checks the original receipt around the shared
// physical-custody check. The caller already holds p.mu.
func (p *Producer) retainedWindowCurrentLocked() bool {
	if !p.closed || p.session == nil || p.session.revoked || p.completionCurrent != nil && !p.completionCurrent() {
		return false
	}
	_, ok := p.attest()
	return ok && (p.completionCurrent == nil || p.completionCurrent())
}

// Revoke latches custody closed. A revoked producer never serves or publishes
// again, even if the boundary later re-enrolls the same names.
func (p *Producer) Revoke() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.session != nil {
		p.session.revoked = true
	}
}

func resourceValue(v *uint64) cihealth.ResourceValue {
	if v == nil {
		return cihealth.ResourceValue{}
	}
	return cihealth.ResourceValue{Known: true, Value: *v}
}

// runnerDigest is the opaque source-provided SHA-256 identity of the exact
// original allocation: the immutable incarnation joined to the exact GARM
// row. It is never the instance name.
func runnerDigest(r cihealth.StockRunnerIncarnation, row cihealth.StockRowEvidence) string {
	h := sha256.New()
	fmt.Fprintf(h, "garm-ci-job-runner-incarnation/v1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d\x00%s\x00%s\x00%s",
		r.PeerFingerprint, r.Member, r.Project, r.InstanceName, r.UUID, r.Generation, r.BootID,
		r.ProcessStartTicks, r.StartedAt.UTC().Format(time.RFC3339Nano), row.SourceIdentity, row.RowID)
	return hex.EncodeToString(h.Sum(nil))
}

func scopeDigest(e cihealth.EnrolledRowScope) string {
	h := sha256.New()
	fmt.Fprintf(h, "garm-ci-job-enrolled-row/v1\x00%s\x00%d\x00%s\x00%s\x00%s\x00%s\x00%s\x00%s",
		e.GitHubSource, e.GitHubRepositoryID, e.SourceIdentity, e.ControllerID, e.RepositoryID, e.PoolID, e.ProviderName, e.OwnershipFingerprint)
	return hex.EncodeToString(h.Sum(nil))
}

// bootIDReader, ticksReader, cgroupConfirmer and cgroupAliveChecker are the
// host custody readers. Production uses the real /proc and cgroup v2 syscalls;
// package tests may swap them to simulate a host reboot, replaced epoch, or
// held cgroup without requiring host cgroup delegation.
var (
	bootIDReader       = readHostBootID
	ticksReader        = readProcessStartTicks
	cgroupConfirmer    = confirmHeldCgroup
	cgroupAliveChecker = checkHeldCgroupAlive
	pointCapturer      = Capture
)

// readHostBootID reads the host boot ID. A changed boot ID across a read
// means the host rebooted and every retained epoch is void.
func readHostBootID() (string, error) {
	raw, err := os.ReadFile(hostBootIDPath)
	if err != nil {
		return "", err
	}
	id := strings.TrimSpace(string(raw))
	if len(id) != 36 {
		return "", ErrUnverified
	}
	return id, nil
}

// readProcessStartTicks reads the process start time (clock ticks since
// boot) from /proc/<pid>/stat, field 22. Combined with the boot ID it pins
// the exact process epoch; PID reuse changes the ticks.
func readProcessStartTicks(pid int) (uint64, error) {
	raw, err := os.ReadFile(fmt.Sprintf(procStatPath, pid))
	if err != nil {
		return 0, err
	}
	// comm may contain spaces and parentheses; fields resume after the last ')'.
	idx := strings.LastIndexByte(string(raw), ')')
	if idx < 0 {
		return 0, ErrUnverified
	}
	fields := strings.Fields(string(raw[idx+1:]))
	// fields[0] is state (field 3); start time is field 22, index 19 here.
	if len(fields) < 20 {
		return 0, ErrUnverified
	}
	return strconv.ParseUint(fields[19], 10, 64)
}
