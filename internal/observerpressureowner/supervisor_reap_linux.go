//go:build linux

package observerpressureowner

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"

	"golang.org/x/sys/unix"
)

// Supervisor owns one direct child at a time. The trusted caller must retain
// one Supervisor per authority for its entire lifetime; it must not be copied.
// This is process-local coordination, not a host lock, restart fence, or
// proof about descendants. The prevalidated program must not delegate service.
type Supervisor struct {
	mu     sync.Mutex
	active *Generation
}

// Generation is an opaque token. An old token cannot revoke a newer child.
type Generation struct {
	writer *os.File
	done   chan struct{}
	reaped bool // published by closing done
}

var errGeneration = errors.New("observer generation is active, stale, or not proven reaped")

// Start launches the caller's already validated executable directly. No PATH
// lookup, caller environment, stdio forwarding or additional files. The
// executable receives its sole lifetime reader on fd 3. Validation of the
// executable, arguments, installation and immutable mounts belongs upstream.
func (s *Supervisor) Start(path string, args ...string) (*Generation, error) {
	return s.start(path, nil, nil, args...)
}

func (s *Supervisor) start(path string, input *os.File, cred *syscall.Credential, args ...string) (*Generation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		return nil, errGeneration
	}
	if !filepath.IsAbs(path) {
		return nil, errors.New("observer executable must be absolute")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	defer r.Close()
	cmd := exec.Command(path, args...)
	cmd.Env = []string{}
	if cred != nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	}
	cmd.ExtraFiles = []*os.File{r}
	if input != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, input)
	}
	if cred != nil {
		pair, err := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
		if err != nil {
			w.Close()
			return nil, err
		}
		defer unix.Close(pair[0])
		peer := os.NewFile(uintptr(pair[1]), "pressure-supervisor-peer")
		defer peer.Close()
		cmd.ExtraFiles = append(cmd.ExtraFiles, peer)
	}
	if err := cmd.Start(); err != nil {
		w.Close()
		return nil, err
	}
	g := &Generation{writer: w, done: make(chan struct{})}
	s.active = g
	go func() {
		// An ExitError still carries positive evidence of a reaped child.
		// Wait errors without a process state cannot unlock replacement.
		err := cmd.Wait()
		var exit *exec.ExitError
		g.reaped = cmd.ProcessState != nil && (err == nil || errors.As(err, &exit))
		close(g.done)
	}()
	return g, nil
}

// VerifyInheritedSupervisor consumes the capability created by the installed
// root supervisor. A pipe and a sealed payload alone cannot authenticate who
// launched a collector under the service UID.
func VerifyInheritedSupervisor(fd int) error {
	if fd != 5 {
		return ErrLifetime
	}
	defer unix.Close(fd)
	kind, err := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	peer, peerErr := unix.GetsockoptUcred(fd, unix.SOL_SOCKET, unix.SO_PEERCRED)
	if err != nil || kind != unix.SOCK_SEQPACKET || peerErr != nil ||
		peer.Uid != 0 || peer.Pid <= 1 || int(peer.Pid) != os.Getppid() {
		return ErrLifetime
	}
	return nil
}

// Revoke closes the only writer and waits for actual direct-child exit. The
// context must have a finite deadline. Timeout never permits replacement;
// retry with the same token. No force kill or mutation of host authority.
// Exited becomes readable only after Wait has reaped the original child.
func (g *Generation) Exited() <-chan struct{} { return g.done }

func (s *Supervisor) Revoke(ctx context.Context, g *Generation) error {
	if ctx == nil {
		return errors.New("bounded revoke context required")
	}
	if d, ok := ctx.Deadline(); !ok || d.IsZero() {
		return errors.New("bounded revoke context required")
	}
	s.mu.Lock()
	if g == nil || s.active != g {
		s.mu.Unlock()
		return errGeneration
	}
	if g.writer != nil {
		_ = g.writer.Close()
		g.writer = nil
	}
	s.mu.Unlock()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-g.done:
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if !g.reaped || s.active != g {
		return errGeneration
	}
	s.active = nil
	return nil
}
