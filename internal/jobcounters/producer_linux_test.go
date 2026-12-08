//go:build linux

package jobcounters

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
)

var producerJob = cihealth.JobKey{
	Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 23, WorkflowID: 11, RunID: 90, Attempt: 2},
	JobID:   123,
}

func producerRow() cihealth.StockRowEvidence {
	return cihealth.StockRowEvidence{
		SourceIdentity: strings.Repeat("1", 64), ControllerID: "11111111-1111-4111-8111-111111111111",
		RepositoryID: "22222222-2222-4222-8222-222222222222", PoolID: "33333333-3333-4333-8333-333333333333",
		RowID: "44444444-4444-4444-8444-444444444444", ProviderName: "fixture",
		OwnershipFingerprint: strings.Repeat("2", 64), AgentID: 81, ObservedAt: time.Now().UTC(),
	}
}

func producerEnrolled(row cihealth.StockRowEvidence) cihealth.EnrolledRowScope {
	return cihealth.EnrolledRowScope{
		GitHubSource: producerJob.Attempt.Source, GitHubRepositoryID: producerJob.Attempt.RepositoryID,
		SourceIdentity: row.SourceIdentity, ControllerID: row.ControllerID, RepositoryID: row.RepositoryID,
		PoolID: row.PoolID, ProviderName: row.ProviderName, OwnershipFingerprint: row.OwnershipFingerprint,
	}
}

// producerDossier builds a structurally valid dossier around the given held
// descriptor and epoch. Tests bend one member at a time.
func producerDossier(t *testing.T, cgroup *os.File, initPID int, boot string, ticks uint64) Dossier {
	t.Helper()
	row := producerRow()
	return Dossier{
		Job: producerJob, RunnerAgentID: row.AgentID, Enrolled: producerEnrolled(row), Row: row,
		Runtime: cihealth.StockRunnerIncarnation{
			PeerFingerprint: strings.Repeat("3", 64), Member: "member-a", Project: "reviewed-project",
			InstanceName: "runner-one", UUID: "55555555-5555-4555-8555-555555555555",
			Generation: "66666666-6666-4666-8666-666666666666", BootID: boot,
			ProcessStartTicks: ticks, StartedAt: time.Now().UTC().Add(-time.Minute),
		},
		InstanceCreatedAt: time.Now().UTC().Add(-2 * time.Minute), AllocationObservedAt: time.Now().UTC().Add(-time.Minute),
		InitPID: initPID, Cgroup: cgroup, Current: func() bool { return true },
	}
}

func stubEpoch(t *testing.T, boot string, ticks uint64) {
	t.Helper()
	oldBoot, oldTicks := bootIDReader, ticksReader
	bootIDReader = func() (string, error) { return boot, nil }
	ticksReader = func(int) (uint64, error) { return ticks, nil }
	t.Cleanup(func() { bootIDReader, ticksReader = oldBoot, oldTicks })
}

// A closed *os.File can still yield a RawConn. Control then returns without
// invoking its callback; absence of a descriptor check must refuse custody.
func TestProducerAttestRefusesClosedDescriptor(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if err := dir.Close(); err != nil {
		t.Fatal(err)
	}
	stubEpoch(t, "boot-fixture", 42)
	p := &Producer{boundary: func() bool { return true }, bootID: "boot-fixture", startTick: 42, cgroup: dir}
	if _, ok := p.attest(); ok {
		t.Fatal("closed descriptor attested as current")
	}
}

func TestOpenRefusesIncoherentDossier(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stubEpoch(t, "boot-fixture", 42)
	for name, bend := range map[string]func(*Dossier){
		"missing job source":       func(d *Dossier) { d.Job.Attempt.Source = "" },
		"missing job id":           func(d *Dossier) { d.Job.JobID = 0 },
		"agent mismatch":           func(d *Dossier) { d.RunnerAgentID++ },
		"enrollment pool mismatch": func(d *Dossier) { d.Enrolled.PoolID = d.Enrolled.RepositoryID },
		"enrollment repo mismatch": func(d *Dossier) { d.Enrolled.GitHubRepositoryID++ },
		"incomplete incarnation":   func(d *Dossier) { d.Runtime.BootID = "" },
		"zero process epoch":       func(d *Dossier) { d.Runtime.ProcessStartTicks = 0 },
		"creation after start":     func(d *Dossier) { d.InstanceCreatedAt = d.Runtime.StartedAt.Add(time.Hour) },
		"allocation before create": func(d *Dossier) { d.AllocationObservedAt = d.InstanceCreatedAt.Add(-time.Hour) },
		"missing cgroup":           func(d *Dossier) { d.Cgroup = nil },
		"missing init pid":         func(d *Dossier) { d.InitPID = 1 },
		"missing custody hook":     func(d *Dossier) { d.Current = nil },
		"boot id mismatch":         func(d *Dossier) { d.Runtime.BootID = "00000000-0000-0000-0000-000000000000" },
		"epoch ticks mismatch":     func(d *Dossier) { d.Runtime.ProcessStartTicks = 43 },
	} {
		t.Run(name, func(t *testing.T) {
			d := producerDossier(t, dir, 4242, "boot-fixture", 42)
			bend(&d)
			if p, err := Open(t.Context(), d); !errors.Is(err, ErrProducer) || p != nil {
				t.Fatalf("incoherent dossier installed: %v", err)
			}
		})
	}
}

func TestOpenRefusesOrdinaryDirectory(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stubEpoch(t, "boot-fixture", 42)
	d := producerDossier(t, dir, 4242, "boot-fixture", 42)
	if _, err := Open(t.Context(), d); !errors.Is(err, ErrProducer) {
		t.Fatal("an ordinary directory was accepted as a workload cgroup", err)
	}
}

func TestHostEpochReaders(t *testing.T) {
	boot, err := readHostBootID()
	if err != nil || len(boot) != 36 {
		t.Fatal("host boot ID unreadable", err)
	}
	ticks, err := readProcessStartTicks(os.Getpid())
	if err != nil || ticks == 0 {
		t.Fatal("own process start ticks unreadable", err)
	}
	// The same process read twice must agree; a bogus PID must fail closed.
	again, err := readProcessStartTicks(os.Getpid())
	if err != nil || again != ticks {
		t.Fatal("process epoch unstable", ticks, again, err)
	}
	if _, err := readProcessStartTicks(1 << 30); err == nil {
		t.Fatal("missing process produced an epoch")
	}
}

func TestDigestsBindExactIdentity(t *testing.T) {
	row := producerRow()
	d := producerDossier(t, nil, 2, "boot", 1)
	first := runnerDigest(d.Runtime, row)
	if first != runnerDigest(d.Runtime, row) || len(first) != 64 {
		t.Fatal("runner digest not deterministic")
	}
	other := d.Runtime
	other.ProcessStartTicks++
	if runnerDigest(other, row) == first {
		t.Fatal("epoch not bound into the runner digest")
	}
	otherRow := row
	otherRow.RowID = "55555555-5555-4555-8555-555555555555"
	if runnerDigest(d.Runtime, otherRow) == first {
		t.Fatal("row not bound into the runner digest")
	}
	otherScope := producerEnrolled(row)
	otherScope.PoolID = otherScope.RepositoryID
	if scopeDigest(producerEnrolled(row)) == scopeDigest(otherScope) {
		t.Fatal("enrollment digest insensitive")
	}
}

// --- Real-cgroup custody tests -------------------------------------------
//
// These run against a real child cgroup with a real workload process. They
// need a writable cgroup v2 subtree: the test's own non-root cgroup or a
// sudo-created one on a disposable runner. They skip where neither exists.

// cgroupTestsRequired reports whether the disposable real-cgroup tests must
// run (CI) rather than skip (an environment without a writable cgroup).
func cgroupTestsRequired() bool { return os.Getenv("GCC_JOB_USAGE_CGROUP_TESTS") == "1" }

func cgroupUnavailable(t *testing.T, format string, args ...any) {
	t.Helper()
	if cgroupTestsRequired() {
		t.Fatalf("disposable cgroup required but unavailable: "+format, args...)
	}
	t.Skipf(format, args...)
}

// testCgroup creates one child cgroup, starts a workload in it and returns
// the opened directory and the workload PID. Cleanup kills the workload and
// removes the cgroup.
func testCgroup(t *testing.T, workload []string) (*os.File, int) {
	t.Helper()
	parent, own := ownWritableCgroup(t)
	name := "gcc-jobcounters-" + strconv.Itoa(os.Getpid()) + "-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	path := parent + "/" + name
	if out, err := sudoCgroup("mkdir", path); err != nil {
		cgroupUnavailable(t, "cannot create a disposable cgroup: %v (%s)", err, out)
	}
	cmd := exec.Command(workload[0], workload[1:]...)
	if err := cmd.Start(); err != nil {
		sudoCgroup("rmdir", path)
		t.Fatal(err)
	}
	pid := cmd.Process.Pid
	if out, err := sudoCgroupWrite(path+"/cgroup.procs", strconv.Itoa(pid)); err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		sudoCgroup("rmdir", path)
		cgroupUnavailable(t, "cannot place the workload in the disposable cgroup: %v (%s)", err, out)
	}
	dir, err := os.Open(path)
	if err != nil {
		cmd.Process.Kill()
		cmd.Wait()
		sudoCgroup("rmdir", path)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		dir.Close()
		sudoCgroup("rmdir", path)
	})
	_ = own
	return dir, pid
}

// prepareCgroupParent enables the cpu and memory controllers for children of
// the candidate and probes that a child actually gets cpu.stat and
// memory.current.
func prepareCgroupParent(t *testing.T, candidate string) bool {
	t.Helper()
	exec.Command("sudo", "-n", "sh", "-c", "printf '+cpu +memory' > \"$1\"", "sh", candidate+"/cgroup.subtree_control").Run()
	probe := candidate + "/.gcc-probe-" + strconv.Itoa(os.Getpid())
	if out, err := sudoCgroup("mkdir", probe); err != nil {
		t.Logf("cgroup probe mkdir %s: %v (%s)", probe, err, out)
		return false
	}
	defer sudoCgroup("rmdir", probe)
	for _, file := range []string{"cpu.stat", "memory.current"} {
		if _, err := os.Stat(probe + "/" + file); err != nil {
			t.Logf("cgroup probe %s lacks %s: %v", probe, file, err)
			return false
		}
	}
	return true
}

// ownWritableCgroup reports a cgroup directory under which the test may
// create a measurable workload child, preferring the test's own non-root
// cgroup and falling back to the cgroup root.
func ownWritableCgroup(t *testing.T) (string, bool) {
	t.Helper()
	data, err := os.ReadFile("/proc/self/cgroup")
	if err == nil {
		t.Logf("/proc/self/cgroup: %s", strings.TrimSpace(string(data)))
		for line := range strings.SplitSeq(string(data), "\n") {
			if path, ok := strings.CutPrefix(line, "0::"); ok && path != "/" && filepath.IsAbs(path) {
				if full := filepath.Join("/sys/fs/cgroup", path); prepareCgroupParent(t, full) {
					return full, true
				}
			}
		}
	}
	if prepareCgroupParent(t, "/sys/fs/cgroup") {
		return "/sys/fs/cgroup", false
	}
	cgroupUnavailable(t, "no writable cgroup v2 subtree with cpu+memory for the disposable workload")
	return "", false
}

func sudoCgroup(args ...string) (string, error) {
	full := append([]string{"-n"}, args...)
	out, err := exec.Command("sudo", full...).CombinedOutput()
	return string(out), err
}

func sudoCgroupWrite(file, value string) (string, error) {
	out, err := exec.Command("sudo", "-n", "sh", "-c", "printf %s \"$1\" > \"$2\"", "sh", value, file).CombinedOutput()
	return string(out), err
}

func realDossier(t *testing.T, dir *os.File, pid int) Dossier {
	t.Helper()
	boot, err := readHostBootID()
	if err != nil {
		t.Fatal(err)
	}
	ticks, err := readProcessStartTicks(pid)
	if err != nil {
		t.Fatal(err)
	}
	return producerDossier(t, dir, pid, boot, ticks)
}

func TestProducerCustodyRealCgroup(t *testing.T) {
	dir, pid := testCgroup(t, []string{"sleep", "60"})
	p, err := Open(t.Context(), realDossier(t, dir, pid))
	if err != nil {
		t.Fatal("real workload cgroup refused", err)
	}
	defer p.Revoke()
	start := time.Now().UTC()
	for range 3 {
		if err := p.Sample(t.Context()); err != nil {
			t.Fatal("bounded sample failed", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	end := time.Now().UTC()
	execution := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: producerRow().AgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: end, ObservedAt: end,
	}
	if err := p.Close(execution, nil); err != nil {
		t.Fatal("close against the exact completion failed", err)
	}
	w, ok := p.ExactWindow()
	if !ok || w.Count != 3 || !w.Current() {
		t.Fatalf("retained window missing or not current: %+v", w)
	}
	var last uint64
	for i := range w.Count {
		sample, runtime, err := w.Read(t.Context(), i)
		if err != nil || runtime != w.Initial.Runtime || sample.Job != producerJob ||
			sample.RunnerIncarnation != w.Initial.RunnerIncarnation || !sample.CPUTimeNanos.Known || !sample.RAMBytes.Known {
			t.Fatalf("sample %d lost its binding: %+v %v", i, sample, err)
		}
		if sample.DiskReadBytes.Known || sample.DiskWriteBytes.Known || sample.DiskUsedBytes.Known {
			t.Fatal("unenrolled disk metric released")
		}
		if i > 0 && sample.CPUTimeNanos.Value < last {
			t.Fatal("cumulative CPU counter decreased")
		}
		last = sample.CPUTimeNanos.Value
	}
}

func TestProducerRefusesNonMemberInit(t *testing.T) {
	dir, _ := testCgroup(t, []string{"sleep", "60"})
	// The test process is not a member of the new child cgroup.
	d := realDossier(t, dir, os.Getpid())
	if _, err := Open(t.Context(), d); !errors.Is(err, ErrProducer) {
		t.Fatal("an init outside the held cgroup was accepted", err)
	}
}

func TestProducerRevokesOnEpochChangeDuringCapture(t *testing.T) {
	dir, pid := testCgroup(t, []string{"sleep", "60"})
	d := realDossier(t, dir, pid)
	p, err := Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Revoke()
	if err := p.Sample(t.Context()); err != nil {
		t.Fatal(err)
	}
	// Simulate the workload process being replaced under the same PID: the
	// start ticks no longer match the leased epoch.
	old := ticksReader
	ticksReader = func(int) (uint64, error) { return d.Runtime.ProcessStartTicks + 1, nil }
	t.Cleanup(func() { ticksReader = old })
	if err := p.Sample(t.Context()); err == nil {
		t.Fatal("epoch drift during capture was not refused")
	}
	end := time.Now().UTC()
	execution := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: d.RunnerAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: end.Add(-time.Second), EndedAt: end, ObservedAt: end,
	}
	if err := p.Close(execution, nil); err == nil {
		t.Fatal("a revoked custody closed against a completion")
	}
	if _, ok := p.ExactWindow(); ok {
		t.Fatal("a revoked custody served its window")
	}
}

func TestProducerRevokesOnBoundaryLoss(t *testing.T) {
	dir, pid := testCgroup(t, []string{"sleep", "60"})
	d := realDossier(t, dir, pid)
	live := true
	d.Current = func() bool { return live }
	p, err := Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Revoke()
	if err := p.Sample(t.Context()); err != nil {
		t.Fatal(err)
	}
	live = false
	if err := p.Sample(t.Context()); err == nil {
		t.Fatal("sampled after the original binding was revoked")
	}
	if _, ok := p.ExactWindow(); ok {
		t.Fatal("revoked custody served its window")
	}
}

func TestProducerCloseRefusesWrongExecution(t *testing.T) {
	dir, pid := testCgroup(t, []string{"sleep", "60"})
	d := realDossier(t, dir, pid)
	p, err := Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Revoke()
	start := time.Now().UTC()
	if err := p.Sample(t.Context()); err != nil {
		t.Fatal(err)
	}
	end := time.Now().UTC()
	base := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: d.RunnerAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: end, ObservedAt: end,
	}
	for name, bend := range map[string]func(*cihealth.StockJobExecutionObservation){
		"sibling attempt":  func(x *cihealth.StockJobExecutionObservation) { x.Job.Attempt.Attempt++ },
		"wrong job":        func(x *cihealth.StockJobExecutionObservation) { x.Job.JobID++ },
		"wrong runner":     func(x *cihealth.StockJobExecutionObservation) { x.RunnerAgentID++ },
		"still executing":  func(x *cihealth.StockJobExecutionObservation) { x.State = cihealth.StockJobObservedExecuting },
		"end before start": func(x *cihealth.StockJobExecutionObservation) { x.EndedAt = x.StartedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			x := base
			bend(&x)
			if err := p.Close(x, nil); err == nil {
				t.Fatal("a wrong completion joined the leased job")
			}
		})
	}
	if err := p.Close(base, nil); err != nil {
		t.Fatal("the exact completion was refused", err)
	}
}

func TestProducerStoppedCloseServesRetainedWindow(t *testing.T) {
	dir, pid := testCgroup(t, []string{"sleep", "60"})
	d := realDossier(t, dir, pid)
	p, err := Open(t.Context(), d)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Revoke()
	start := time.Now().UTC()
	for range 3 {
		if err := p.Sample(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The runner is torn down before the completion is joined: the exact init
	// is gone, so custody closes on positive stopped evidence instead of a
	// live epoch re-read, and still serves only the retained in-window points.
	stop := time.Now().UTC()
	if err := syscall.Kill(pid, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	execution := cihealth.StockJobExecutionObservation{
		Job: producerJob, RunnerAgentID: d.RunnerAgentID, State: cihealth.StockJobObservedEnded,
		StartedAt: start, EndedAt: stop, ObservedAt: stop,
	}
	if err := p.Close(execution, &stop); err != nil {
		t.Fatal("stopped close refused", err)
	}
	w, ok := p.ExactWindow()
	if !ok || w.Count != 3 || w.Closing.State != cihealth.StockRunnerObservedStopped || !w.Closing.TeardownAt.Equal(stop) {
		t.Fatalf("stopped window not retained: %+v", w)
	}
	if !w.Current() {
		t.Fatal("stopped custody is not current after the workload exited")
	}
}

func TestTypedOriginalCompletionRequiresMatchingIdentityAndSealedJoin(t *testing.T) {
	p := &Producer{job: producerJob, agent: 42, row: producerRow(), originalResourceID: "original-resource"}
	good := admission.CompletedRunnerFacts{
		Job: p.job, RunnerID: p.agent, ResourceID: p.originalResourceID, StockSourceID: p.row.SourceIdentity,
		StockInstanceUUID: p.row.RowID, StockPoolUUID: p.row.PoolID,
	}
	if !p.matchesOriginalCompletion(good) {
		t.Fatal("matching projection did not preserve identity")
	}
	for _, change := range []func(*admission.CompletedRunnerFacts){
		func(f *admission.CompletedRunnerFacts) { f.Job.Attempt.Attempt++ },
		func(f *admission.CompletedRunnerFacts) { f.RunnerID++ },
		func(f *admission.CompletedRunnerFacts) { f.ResourceID = "replacement-resource" },
		func(f *admission.CompletedRunnerFacts) { f.StockSourceID = "foreign-source" },
		func(f *admission.CompletedRunnerFacts) { f.StockInstanceUUID = "foreign-row" },
		func(f *admission.CompletedRunnerFacts) { f.StockPoolUUID = "foreign-pool" },
	} {
		wrong := good
		change(&wrong)
		if p.matchesOriginalCompletion(wrong) {
			t.Fatal("mismatched identity accepted")
		}
	}
	if err := p.CloseFromOriginalRegistration(context.Background(), &admission.SQLiteStore{},
		admission.NativeCounterRegistration{}, demandrepair.ExactJobCompletion{}); !errors.Is(err, ErrUnverified) || p.closed {
		t.Fatal("zero registration or receipt did not refuse closed", err)
	}
}
