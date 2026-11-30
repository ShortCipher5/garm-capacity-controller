//go:build linux

package protectedinit

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

const protectedLifecycleFixture = "CAPACITY_PROTECTED_LIFECYCLE_FIXTURE"
const protectedLifecycleKernelFixture = "CAPACITY_PROTECTED_LIFECYCLE_PID_NAMESPACE"

func TestLocalProtectedLifecycle(t *testing.T) {
	for _, mode := range []string{"completed", "interface-still-up", "journal-interrupted"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestLocalProtectedLifecycleHelper$")
			cmd.Env = append(os.Environ(), protectedLifecycleFixture+"="+mode, "CAPACITY_PROTECTED_LIFECYCLE_DIR="+dir)
			if os.Getenv(protectedLifecycleKernelFixture) == "1" {
				// No namespace privileges escape to the host. No syscall in
				// this fixture needs host root or changes network interfaces.
				cmd.SysProcAttr = &syscall.SysProcAttr{
					Cloneflags:  unix.CLONE_NEWUSER | unix.CLONE_NEWPID,
					UidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getuid(), Size: 1}},
					GidMappings: []syscall.SysProcIDMap{{ContainerID: 0, HostID: os.Getgid(), Size: 1}},
				}
			}
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			defer in.Close()
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			exited := make(chan error, 1)
			go func() { exited <- cmd.Wait() }()
			defer func() { _ = cmd.Process.Kill() }()

			awaitLifecycleMarker(t, ctx, filepath.Join(dir, "ready"))
			if err := cmd.Process.Signal(syscall.SIGPWR); err != nil {
				t.Fatal(err)
			}
			awaitLifecycleMarker(t, ctx, filepath.Join(dir, "halt-held"))
			journal := filepath.Join(dir, "original-incarnation")
			before := readLifecycleFixture(t, journal)
			if before.State != "launch_unknown" || before.GuestNetworkClosed || before.JobCompletionAuthorized {
				t.Fatalf("halt exposed a terminal record while worker was still alive: %+v", before)
			}
			if _, err := os.Stat(filepath.Join(dir, "network-checked")); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("network changed before descendants drained: %v", err)
			}
			select {
			case err := <-exited:
				t.Fatalf("halt interrupted unfinished work: %v", err)
			default:
			}

			if _, err := in.Write([]byte("finish-worker\n")); err != nil {
				t.Fatal(err)
			}
			_ = in.Close()
			select {
			case err := <-exited:
				if err != nil {
					t.Fatal(err)
				}
			case <-ctx.Done():
				t.Fatal("fixture did not finish after released worker")
			}
			awaitLifecycleMarker(t, ctx, filepath.Join(dir, "network-checked"))
			after := readLifecycleFixture(t, journal)
			if mode == "completed" {
				if after.State != "process_tree_exited_unqualified" || !after.GuestNetworkClosed ||
					after.ExitCode != 7 || after.JobCompletionAuthorized || after.At.Before(before.At) ||
					after.Incarnation != before.Incarnation || after.Domain != before.Domain || after.LauncherSHA256 != before.LauncherSHA256 {
					t.Fatalf("wrong original terminal receipt: %+v", after)
				}
			} else if after != before {
				t.Fatalf("failed closure or publish replaced launch uncertainty: %+v", after)
			}
			// The marker does not disappear after either a successful local
			// halt or an unqualified shutdown. A second process cannot boot
			// the same incarnation just because no worker PID exists.
			if err := consumeLaunchJournal(journal, before); !errors.Is(err, ErrRefused) || readLifecycleFixture(t, journal) != after {
				t.Fatal("an existing incarnation was adopted or its journal changed")
			}
		})
	}
}

func TestLocalProtectedLifecycleHelper(t *testing.T) {
	mode, dir := os.Getenv(protectedLifecycleFixture), os.Getenv("CAPACITY_PROTECTED_LIFECYCLE_DIR")
	if mode == "" {
		return
	}
	if os.Getenv(protectedLifecycleKernelFixture) == "1" {
		if os.Getpid() != 1 || os.Geteuid() != 0 {
			t.Fatal("namespace scenario is not real PID1")
		}
	} else if err := unix.Prctl(unix.PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0); err != nil {
		t.Fatal(err)
	}
	write := func(name string) error { return os.WriteFile(filepath.Join(dir, name), []byte("fixture"), 0600) }
	journal := filepath.Join(dir, "original-incarnation")
	record := Record{Domain: strings.Repeat("a", 64), Incarnation: strings.Repeat("b", 64), LauncherSHA256: strings.Repeat("c", 64), State: "launch_unknown", At: time.Now().UTC(), ExitCode: -1}
	if err := consumeLaunchJournal(journal, record); err != nil {
		t.Fatal(err)
	}
	if mode == "journal-interrupted" {
		if err := os.WriteFile(filepath.Join(journal, "next"), []byte("partial"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	shutdown, stop := watchShutdown()
	defer stop()
	// The shell exits with code 7, leaving an orphan waiting on the
	// harness-only FD. It writes the marker just before its natural exit.
	p, err := os.StartProcess("/bin/sh", []string{"sh", "-c", `(IFS= read -r command <&3 && [ "$command" = finish-worker ] && printf finished > "$1/worker-finished") & exit 7`, "sh", dir},
		&os.ProcAttr{Files: []*os.File{os.Stdin, os.Stdout, os.Stderr, os.Stdin}})
	if err != nil {
		t.Fatal(err)
	}
	id := p.Pid
	_ = p.Release()
	if err := write("ready"); err != nil {
		t.Fatal(err)
	}
	probe := make(chan error, 1)
	go func() {
		until := time.NewTimer(5 * time.Second)
		defer until.Stop()
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			shutdown.mu.Lock()
			pending, finished := shutdown.requested, shutdown.fenced
			shutdown.mu.Unlock()
			if pending {
				if finished {
					probe <- errors.New("early halt was not held")
				} else {
					probe <- write("halt-held")
				}
				return
			}
			select {
			case <-tick.C:
			case <-until.C:
				probe <- errors.New("did not receive halt signal")
				return
			}
		}
	}()
	// This is a deterministic interface readback control, not a claim
	// about real network namespace devices or any GitHub connection.
	down := false
	network := func() error {
		if err := <-probe; err != nil {
			t.Error(err)
			return ErrRefused
		}
		if _, err := os.Stat(filepath.Join(dir, "worker-finished")); err != nil {
			t.Error("network callback ran before descendant exited", err)
			return ErrRefused
		}
		if err := write("network-checked"); err != nil {
			return err
		}
		return closeGuestNetworkWith(func() ([]net.Interface, error) {
			var flags net.Flags = net.FlagUp
			if down && mode != "interface-still-up" {
				flags = 0
			}
			return []net.Interface{{Name: "lo", Index: 1, Flags: net.FlagLoopback}, {Name: "eth0", Index: 2, Flags: flags}}, nil
		}, func(name string) error {
			if name != "eth0" {
				return ErrRefused
			}
			down = true
			return nil
		})
	}
	err = finishListener(id, journal, record, shutdown, network)
	if mode == "completed" {
		if err != nil {
			t.Fatal(err)
		}
		return
	}
	if !errors.Is(err, ErrRefused) {
		t.Fatalf("local ambiguity did not retain unknown state: %v", err)
	}
	select {
	case <-shutdown.done:
		t.Fatal("local ambiguity allowed halt")
	default:
	}
}

func awaitLifecycleMarker(t *testing.T, ctx context.Context, path string) {
	t.Helper()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		if _, err := os.Stat(path); err == nil {
			return
		} else if !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		select {
		case <-tick.C:
		case <-ctx.Done():
			t.Fatalf("fixture did not produce marker %s", filepath.Base(path))
		}
	}
}

func readLifecycleFixture(t *testing.T, journal string) Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(journal, "state.json"))
	var r Record
	if err != nil || json.Unmarshal(b, &r) != nil {
		t.Fatal("missing or malformed protected launch journal", err)
	}
	return r
}

func TestConsumeDoesNotAdoptAnEmptyInterruptedJournal(t *testing.T) {
	journal := filepath.Join(t.TempDir(), "interrupted-incarnation")
	if err := os.Mkdir(journal, 0700); err != nil {
		t.Fatal(err)
	}
	if err := consumeLaunchJournal(journal, Record{State: "launch_unknown", ExitCode: -1}); !errors.Is(err, ErrRefused) {
		t.Fatal("an empty previous launch claim was adopted", err)
	}
	if got, err := os.ReadDir(journal); err != nil || len(got) != 0 {
		t.Fatal("refused attempt touched the retained claim", got, err)
	}
}
