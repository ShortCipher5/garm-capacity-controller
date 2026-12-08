//go:build linux

package observerpressureowner

import (
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const launchInputLimit = 128 << 10
const launchInputSeals = unix.F_SEAL_WRITE | unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL

func sealLaunchInput(raw []byte) (*os.File, error) {
	if len(raw) == 0 || len(raw) > launchInputLimit {
		return nil, ErrLifetime
	}
	fd, err := unix.MemfdCreate("signed-pressure-launch", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	if err != nil {
		return nil, ErrLifetime
	}
	file := os.NewFile(uintptr(fd), "signed-pressure-launch")
	n, err := file.Write(raw)
	if err != nil || n != len(raw) {
		_ = file.Close()
		return nil, ErrLifetime
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, launchInputSeals); err != nil {
		_ = file.Close()
		return nil, ErrLifetime
	}
	return file, nil
}

// ReadLaunchInput consumes the bounded sealed startup input inherited by the
// collector. The caller still authenticates the signed roster and lifetime.
func ReadLaunchInput(fd int) ([]byte, error) {
	if fd < 4 {
		return nil, ErrLifetime
	}
	file := os.NewFile(uintptr(fd), "signed-pressure-launch")
	defer file.Close()
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	var st unix.Stat_t
	if err != nil || seals&launchInputSeals != launchInputSeals || unix.Fstat(fd, &st) != nil ||
		st.Mode&unix.S_IFMT != unix.S_IFREG || st.Size <= 0 || st.Size > launchInputLimit {
		return nil, ErrLifetime
	}
	raw, err := io.ReadAll(io.NewSectionReader(file, 0, st.Size))
	if err != nil || int64(len(raw)) != st.Size {
		return nil, ErrLifetime
	}
	return raw, nil
}
