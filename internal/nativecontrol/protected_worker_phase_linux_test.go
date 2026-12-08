//go:build linux && garm_protected_worker_phase_review

package nativecontrol

import (
	"context"
	"encoding/hex"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/jobcounters"
	"golang.org/x/sys/unix"
)

func fixturePhasePin() protectedWorkerPhasePin {
	return protectedWorkerPhasePin{
		epoch: [32]byte{1}, dispatch: [16]byte{1}, jobUID: 65531,
		allocation: jobcounters.FreshScope{
			Job:      cihealth.JobKey{Attempt: cihealth.AttemptKey{Source: "fixture", RepositoryID: 10, WorkflowID: 20, RunID: 30, Attempt: 1}, JobID: 40},
			RunnerID: 50, Fingerprint: "2222222222222222222222222222222222222222222222222222222222222222",
		},
	}
}

// A disposable synthetic Worker implements the fixed reply independently of
// the reader's transport and cgroup calls. The fixture does NOT run a stock
// GitHub Worker or assert that the installed original owner can mint this pin.
func runPhaseFixturePeer(c net.Conn, pin protectedWorkerPhasePin, mode string) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	var first [32]byte
	for i := 0; i < 2; i++ {
		var nonce [32]byte
		if _, err := io.ReadFull(c, nonce[:]); err != nil {
			return
		}
		switch {
		case mode == "end" && i == 1:
			return
		case mode == "replay" && i == 1:
			nonce = first
		case mode == "replace" && i == 1:
			pin.epoch[0]++
		case mode == "foreign" && i == 0:
			pin.allocation.Job.JobID++
		}
		reply := workerPhaseReply(nonce, pin)
		if _, e := c.Write(reply[:]); e != nil {
			return
		}
		first = nonce
	}
	// Stay live until the collector has checked the final reply and closed.
	var b [1]byte
	_, _ = c.Read(b[:])
}

// Only the synthetic transport harness gets a fixture reader. The reviewed
// owner requires a real Producer, which refuses fake cgroup files.
func phaseFixtureAccounting(ctx context.Context, s jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
	if ctx.Err() != nil || s != fixturePhasePin().allocation {
		return jobcounters.FreshCounters{}, ErrControl
	}
	cpu, ram := uint64(37000), uint64(0)
	return jobcounters.FreshCounters{CPU: &cpu, RAM: &ram}, nil
}

func listenPhaseFixture(t *testing.T, dir string) *net.UnixListener {
	t.Helper()
	p := filepath.Join(dir, "w.sock")
	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: p, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	return l
}

func TestProtectedWorkerPhaseLocalFrameRead(t *testing.T) {
	t.Run("late-owner-same-live-process", testProtectedWorkerLateOwner)
	for _, tc := range []struct {
		mode string
		read bool
		ok   bool
	}{{"active", true, true}, {"end", true, false}, {"replay", true, false}, {"replace", true, false}, {"foreign", false, false}, {"revoked", true, false}} {
		t.Run(tc.mode, func(t *testing.T) {
			// Exercising protocol and accounting locally does not require
			// an OS socket or claim the distinct-credential check ran.
			c, peer := net.Pipe()
			pin := fixturePhasePin()
			done := make(chan struct{})
			go func() { defer close(done); runPhaseFixturePeer(peer, pin, tc.mode) }()
			defer func() { _ = c.Close(); <-done }()
			calls, active := 0, true
			capture := func(ctx context.Context, s jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
				calls++
				if tc.mode == "revoked" {
					active = false
				}
				return phaseFixtureAccounting(ctx, s)
			}
			got, err := readWorkerPhaseExchange(t.Context(), c, pin, func() bool { return active }, capture)
			if (err == nil) != tc.ok || (calls == 1) != tc.read {
				t.Fatalf("unexpected phase result: error=%v reads=%d", err, calls)
			}
			if !tc.ok {
				if got.point.value.RAM != nil || got.point.value.CPU != nil {
					t.Fatal("refused phase emitted counters")
				}
				return
			}
			if got.allocation != pin.allocation || got.epoch != pin.epoch || !got.point.to.After(got.point.from) ||
				got.point.value.RAM == nil || *got.point.value.RAM != 0 || got.point.value.CPU == nil || *got.point.value.CPU != 37000 {
				t.Fatalf("wrong local-phase CPU/RAM fixture: %+v", got)
			}
		})
	}
}

// A live PID does not keep a previous job's phase pin current. The protocol
// fixture reuses the same real self pidfd, allocation and numeric runner
// across two simulated phases; it does not exercise the distinct-principal
// gate, a Worker launch, or a real workload descriptor.
func testProtectedWorkerLateOwner(t *testing.T) {
	pid := os.Getpid()
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	held := os.NewFile(uintptr(fd), "repeat-phase-test-pidfd")
	defer held.Close()
	old := fixturePhasePin()
	old.pid, old.pidfd = pid, held
	next := old
	next.epoch[0]++
	next.dispatch[0]++

	run := func(owner, worker protectedWorkerPhasePin) (localWorkerPhaseReading, int, int, error) {
		c, peer := net.Pipe()
		done := make(chan struct{})
		replies := 0
		go func() {
			defer close(done)
			defer peer.Close()
			for range 2 {
				var nonce [32]byte
				if _, err := io.ReadFull(peer, nonce[:]); err != nil {
					return
				}
				reply := workerPhaseReply(nonce, worker)
				if n, err := peer.Write(reply[:]); err != nil || n != len(reply) {
					return
				}
				replies++
			}
		}()
		reads := 0
		got, err := readWorkerPhaseExchange(t.Context(), c, owner,
			func() bool { return workerPIDCurrent(owner.pidfd, owner.pid) },
			func(ctx context.Context, scope jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
				reads++
				return phaseFixtureAccounting(ctx, scope)
			})
		_ = c.Close()
		<-done
		return got, reads, replies, err
	}

	first, reads, replies, err := run(old, old)
	if err != nil || reads != 1 || replies != 2 || first.epoch != old.epoch {
		t.Fatal("original phase fixture did not capture one point", err)
	}
	// A new channel presents a freshly nonce-bound reply for the next
	// activation in the same live process. No stale bytes or PID change
	// explain the refusal. It must occur before the first counter read.
	lateFrom := time.Now()
	late, lateReads, lateReplies, lateErr := run(old, next)
	if lateErr == nil || lateReads != 0 || lateReplies != 1 || late != (localWorkerPhaseReading{}) ||
		!workerPIDCurrent(held, pid) || !validFreshBracket(lateFrom, time.Now()) {
		t.Fatalf("late previous owner did not refuse one fresh reply before capture: err=%v replies=%d reads=%d", lateErr, lateReplies, lateReads)
	}
	second, reads, replies, err := run(next, next)
	if err != nil || reads != 1 || replies != 2 || second.epoch != next.epoch || second.allocation != first.allocation {
		t.Fatal("new exact phase pin did not capture the same runner", err)
	}
}

// Independent canonical v1 fixture: changing scope field order or GUID wire
// representation changes bytes the pinned maintained Worker must produce.
func TestProtectedWorkerPhaseWireVector(t *testing.T) {
	p := fixturePhasePin()
	p.dispatch = [16]byte{0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x90, 0xab, 0xcd, 0xef, 0xfa, 0xbc, 0x99, 0x87}
	r := workerPhaseReply([32]byte{0xcc}, p)
	wire := "4741524d00504831cc00000000000000000000000000000000000000000000000000000000000000" +
		"0100000000000000000000000000000000000000000000000000000000000000" +
		"112233445566778890abcdeffabc9987" +
		"44dec2cae86b9bed995a68b84724b9b29ef0bdd1c76c5f73d7379c4c44d62d91"
	if got := hex.EncodeToString(r[:]); len(r) != 120 || got != wire {
		t.Fatalf("worker phase v1 wire changed: %s", got)
	}
}

func TestProtectedWorkerPhaseRejectsSharedCaptureOwnerJobUID(t *testing.T) {
	// The affected case requires a non-root capture owner. Exercise the same
	// principal check the accepted AF_UNIX path uses without changing UIDs.
	for _, tc := range []struct {
		label                         string
		owner, worker, workerGID, job uint32
		allow                         bool
	}{
		{"distinct non-root UIDs", 65530, 65532, 65532, 65531, true},
		{"distinct root capture owner", 0, 65532, 65532, 65531, true},
		{"job shares non-root capture owner", 65531, 65532, 65532, 65531, false},
		{"worker shares capture owner", 65532, 65532, 65532, 65531, false},
		{"worker shares job", 65530, 65531, 65532, 65531, false},
		{"root job", 65530, 65532, 65532, 0, false},
		{"root worker", 65530, 0, 65532, 65531, false},
		{"root worker group", 65530, 65532, 0, 65531, false},
	} {
		t.Run(tc.label, func(t *testing.T) {
			if got := separateWorkerPrincipals(tc.owner, tc.worker, tc.workerGID, tc.job); got != tc.allow {
				t.Fatalf("principal result %v, want %v", got, tc.allow)
			}
		})
	}
}

func TestProtectedWorkerPhasePIDFDPinsOriginal(t *testing.T) {
	fd, err := unix.PidfdOpen(os.Getpid(), 0)
	if err != nil {
		t.Fatal(err)
	}
	pin := os.NewFile(uintptr(fd), "phase-test-pidfd")
	if !workerPIDCurrent(pin, os.Getpid()) || workerPIDCurrent(pin, os.Getpid()+1) {
		t.Fatal("did not recognize exact live test process pidfd")
	}
	_ = pin.Close()
	if workerPIDCurrent(pin, os.Getpid()) {
		t.Fatal("accepted closed pidfd")
	}
	plain, err := os.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer plain.Close()
	if workerPIDCurrent(plain, os.Getpid()) {
		t.Fatal("ordinary descriptor accepted as pidfd")
	}
}

func TestProtectedWorkerFixtureSubprocess(t *testing.T) {
	path := os.Getenv("GARM_PHASE_FIXTURE_SOCKET")
	if path == "" {
		return
	}
	c, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("GARM_PHASE_FIXTURE_BAD") == "1" {
		// A disallowed principal never receives a challenge, even though it
		// can reach this intentionally non-sensitive test socket.
		var b [1]byte
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if n, err := c.Read(b[:]); n != 0 || err != io.EOF {
			t.Fatal("unexpected input to disallowed peer")
		}
		_ = c.Close()
		return
	}
	runPhaseFixturePeer(c, fixturePhasePin(), "active")
}

// An explicit isolated-root fixture is required to exercise real unequal
// kernel principals. No sudo, user modification, network, or workload.
func TestProtectedWorkerPhaseTwoPrincipals(t *testing.T) {
	if os.Getenv("GARM_PROTECTED_WORKER_PHASE_FIXTURE") != "1" {
		t.Skip("set GARM_PROTECTED_WORKER_PHASE_FIXTURE=1 in an isolated root fixture")
	}
	if os.Geteuid() != 0 {
		t.Fatal("the explicit two-principal fixture requires an isolated root process")
	}
	dir, err := os.MkdirTemp("", "garm-ph-uid-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	if err := os.Chmod(dir, 0755); err != nil {
		t.Fatal(err)
	}
	binary, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	entry := filepath.Join(dir, "phase.test")
	if err := os.WriteFile(entry, b, 0755); err != nil {
		t.Fatal(err)
	}
	l := listenPhaseFixture(t, dir)
	socket := l.Addr().String()
	if err := os.Chmod(socket, 0666); err != nil {
		t.Fatal(err)
	}
	start := func(uid uint32, bad bool) (*exec.Cmd, *os.File, *net.UnixConn) {
		t.Helper()
		ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
		t.Cleanup(cancel)
		pidfd := -1
		cmd := exec.CommandContext(ctx, entry, "-test.run=^TestProtectedWorkerFixtureSubprocess$")
		cmd.Env = []string{"GARM_PHASE_FIXTURE_SOCKET=" + socket, "GARM_PHASE_FIXTURE_BAD=" + strconv.Itoa(map[bool]int{true: 1}[bad])}
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uid, Gid: uid, NoSetGroups: false}, PidFD: &pidfd}
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		if pidfd < 0 {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
			t.Fatal("fixture did not acquire original pidfd")
		}
		handle := os.NewFile(uintptr(pidfd), "fixture-worker")
		t.Cleanup(func() { _ = handle.Close(); _ = cmd.Process.Kill(); _ = cmd.Wait() })
		_ = l.SetDeadline(time.Now().Add(2 * time.Second))
		conn, err := l.AcceptUnix()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return cmd, handle, conn
	}
	worker, original, accepted := start(65532, false)
	pin := fixturePhasePin()
	pin.uid, pin.gid, pin.pid, pin.pidfd = 65532, 65532, worker.Process.Pid, original
	wrong, _, disallowed := start(pin.jobUID, true)
	if pin.currentPeer(disallowed) {
		t.Fatal("wrong kernel UID/PID was accepted")
	}
	if _, err := readProtectedWorkerPhase(t.Context(), disallowed, pin, nil); err == nil {
		t.Fatal("job principal passed Worker credential gate")
	}
	if err := wrong.Wait(); err != nil {
		t.Fatal(err)
	}
	if !pin.currentPeer(accepted) {
		t.Fatal("pinned protected process credentials were refused")
	}
	var reads atomic.Int32
	got, err := readWorkerPhaseExchange(t.Context(), accepted, pin, func() bool { return pin.currentPeer(accepted) },
		func(ctx context.Context, s jobcounters.FreshScope) (jobcounters.FreshCounters, error) {
			reads.Add(1)
			return phaseFixtureAccounting(ctx, s)
		})
	if err != nil || reads.Load() != 1 || got.point.value.RAM == nil || *got.point.value.RAM != 0 {
		t.Fatalf("two-principal synthetic read failed: %v", err)
	}
	_ = accepted.Close()
	if err := worker.Wait(); err != nil {
		t.Fatal(err)
	}
	if workerPIDCurrent(original, pin.pid) {
		t.Fatal("exited Worker still current")
	}
}
