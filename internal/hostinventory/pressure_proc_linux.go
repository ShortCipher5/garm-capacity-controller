package hostinventory

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"golang.org/x/sys/unix"
)

const pressureProcReadBudget = time.Second

var ErrPressureProc = errors.New("fixed pressure procfs input unavailable")

// PressureProcSource reads only the fixed pressure input set. Deployment
// must separately verify and hold the exact host procfs root used by the
// reviewed observer. Procfs type, file identities and a boot ID are not a
// proof of enrollment, host origin, or permission to publish.
type PressureProcSource struct {
	state *pressureProcState
}

// Keep the read limit on the constructed source, not on a copyable handle.
type pressureProcState struct {
	read func(context.Context, string, int) ([]byte, error)
	busy atomic.Bool
}

// NewPressureProcSource borrows an already opened procfs root directory. The
// caller retains ownership and must keep it open while using the source.
// The constructor does not open /proc or discover a namespace. No fallback to
// a string path, alternate procfs mount, or older kernel open method is used.
func NewPressureProcSource(proc *os.File) (*PressureProcSource, error) {
	if proc == nil {
		return nil, ErrPressureProc
	}
	root, err := proc.SyscallConn()
	if err != nil {
		return nil, ErrPressureProc
	}
	valid := false
	if err := root.Control(func(fd uintptr) { valid = pressureProcType(int(fd), unix.S_IFDIR) }); err != nil || !valid {
		return nil, ErrPressureProc
	}
	return &PressureProcSource{state: &pressureProcState{read: func(ctx context.Context, path string, limit int) ([]byte, error) {
		return readPressureProcFile(ctx, root, path, limit)
	}}}, nil
}

func pressureProcType(fd int, mode uint32) bool {
	var st unix.Stat_t
	var fs unix.Statfs_t
	return unix.Fstat(fd, &st) == nil && uint32(st.Mode)&unix.S_IFMT == mode &&
		unix.Fstatfs(fd, &fs) == nil && fs.Type == unix.PROC_SUPER_MAGIC
}

func pressureProcEntry(source hosthealth.PressureSource) (string, int) {
	switch source {
	case hosthealth.PressureBootID:
		return "sys/kernel/random/boot_id", 37
	case hosthealth.PressureMeminfo:
		return "meminfo", 64 << 10
	case hosthealth.PressureMemoryPSI:
		return "pressure/memory", 4 << 10
	case hosthealth.PressureIOPSI:
		return "pressure/io", 4 << 10
	case hosthealth.PressureVMStat:
		return "vmstat", 64 << 10
	default:
		return "", 0
	}
}

// Read fits hosthealth.PressureInputs.Read. It stops waiting on cancellation
// or deadline and returns no partial bytes. Even if an in-kernel regular
// procfs read cannot be interrupted, subsequent requests cannot accumulate
// goroutines or descriptors: one private read may drain per source.
func (s *PressureProcSource) Read(ctx context.Context, source hosthealth.PressureSource, maxBytes int) ([]byte, error) {
	path, capBytes := pressureProcEntry(source)
	if s == nil || s.state == nil || s.state.read == nil || !pressureProcLive(ctx) || maxBytes < 1 || maxBytes > capBytes {
		return nil, ErrPressureProc
	}
	state := s.state
	ctx, cancel := context.WithTimeout(ctx, pressureProcReadBudget)
	defer cancel()
	if !state.busy.CompareAndSwap(false, true) {
		return nil, ErrPressureProc
	}
	type result struct {
		data []byte
		err  error
	}
	done := make(chan result, 1)
	go func() {
		data, err := state.read(ctx, path, maxBytes)
		state.busy.Store(false)
		done <- result{data, err}
	}()
	select {
	case <-ctx.Done():
		return nil, ErrPressureProc
	case out := <-done:
		if !pressureProcLive(ctx) || out.err != nil || len(out.data) == 0 || len(out.data) > maxBytes {
			return nil, ErrPressureProc
		}
		return out.data, nil
	}
}

func readPressureProcFile(ctx context.Context, root syscall.RawConn, path string, limit int) ([]byte, error) {
	if !pressureProcLive(ctx) {
		return nil, ErrPressureProc
	}
	fd := -1
	var openErr error
	controlErr := root.Control(func(dir uintptr) {
		fd, openErr = unix.Openat2(int(dir), path, &unix.OpenHow{
			Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NOFOLLOW | unix.O_NONBLOCK,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS |
				unix.RESOLVE_NO_MAGICLINKS | unix.RESOLVE_NO_XDEV,
		})
	})
	if fd < 0 {
		return nil, ErrPressureProc
	}
	file := os.NewFile(uintptr(fd), "fixed pressure procfs input")
	if file == nil {
		unix.Close(fd)
		return nil, ErrPressureProc
	}
	defer file.Close()
	if controlErr != nil || openErr != nil || !pressureProcLive(ctx) || !pressureProcType(fd, unix.S_IFREG) {
		return nil, ErrPressureProc
	}
	return readPressureProcBytes(ctx, file, limit)
}

func readPressureProcBytes(ctx context.Context, reader io.Reader, maxBytes int) ([]byte, error) {
	// The extra byte detects truncation rather than accepting a valid-looking
	// prefix. The public source selector caps maxBytes before arriving here.
	out := make([]byte, maxBytes+1)
	n := 0
	for pressureProcLive(ctx) {
		read, err := reader.Read(out[n:])
		if read < 0 || read > len(out)-n {
			return nil, ErrPressureProc
		}
		n += read
		if n > maxBytes || !pressureProcLive(ctx) {
			return nil, ErrPressureProc
		}
		if errors.Is(err, io.EOF) && n != 0 {
			return out[:n], nil
		}
		if err != nil || read == 0 {
			return nil, ErrPressureProc
		}
	}
	return nil, ErrPressureProc
}

func pressureProcLive(ctx context.Context) bool {
	if ctx == nil || ctx.Err() != nil {
		return false
	}
	at, bounded := ctx.Deadline()
	return !bounded || time.Now().Before(at)
}
