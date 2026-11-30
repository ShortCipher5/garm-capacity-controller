package remotedisktelemetry

import (
	"context"
	"crypto/sha256"
	"io"
	"net"
	"os"
	"strconv"

	"golang.org/x/sys/unix"
)

// A separately authorized, local custody owner holds this identity, never the
// TLS display process. Direct Incus Unix socket access has write authority
// even if our observer uses only GET. In particular, this type is not an
// alternative authentication path for the display listener.
type localIncusDaemon struct {
	pid           int32
	pidfd         *os.File
	exe           localInodeIdentity
	root          localInodeIdentity
	ns            localMountNamespace
	socketPath    string
	socket        localInodeIdentity
	systemdSocket bool
}

type localInodeIdentity struct{ device, inode uint64 }

const incusMaxDaemonExecutableBytes = 128 << 20

func currentPIDFD(fd int) bool {
	p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	n, err := unix.Poll(p, 0)
	return err == nil && n == 0 && p[0].Revents == 0
}

func currentHeldPIDFD(file *os.File) bool {
	if file == nil {
		return false
	}
	raw, err := file.SyscallConn()
	if err != nil {
		return false
	}
	alive := false
	err = raw.Control(func(fd uintptr) { alive = currentPIDFD(int(fd)) })
	return err == nil && alive
}

func inodeIdentity(fd int, kind uint32) (localInodeIdentity, bool) {
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || uint32(st.Mode)&unix.S_IFMT != kind || st.Ino == 0 {
		return localInodeIdentity{}, false
	}
	return localInodeIdentity{uint64(st.Dev), st.Ino}, true
}

// Open only these fixed kernel magic links, scoped to a PID whose kernel
// peer credential and held pidfd were checked by the caller. Using a
// signaled, dead or replaced process as route evidence is forbidden.
func openLocalIncusProc(pid int32, leaf string, flags int) (*os.File, bool) {
	if pid <= 1 || (leaf != "root" && leaf != "ns/mnt" && leaf != "exe") {
		return nil, false
	}
	fd, err := unix.Open("/proc/"+strconv.FormatInt(int64(pid), 10)+"/"+leaf, flags|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	return os.NewFile(uintptr(fd), "incus-daemon-kernel-identity"), true
}

func localRootIdentity() (localInodeIdentity, bool) {
	fd, err := unix.Open("/", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return localInodeIdentity{}, false
	}
	defer unix.Close(fd)
	return inodeIdentity(fd, unix.S_IFDIR)
}

func localIncusProcNamespace(pid int32) (localMountNamespace, bool) {
	f, ok := openLocalIncusProc(pid, "ns/mnt", unix.O_RDONLY)
	if !ok {
		return localMountNamespace{}, false
	}
	defer f.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	fd := int(f.Fd())
	kind, err := unix.IoctlRetInt(fd, unix.NS_GET_NSTYPE)
	if err != nil || kind != unix.CLONE_NEWNS || unix.Fstatfs(fd, &fs) != nil || fs.Type != unix.NSFS_MAGIC ||
		unix.Fstat(fd, &st) != nil || st.Ino == 0 {
		return localMountNamespace{}, false
	}
	return localMountNamespace{device: uint64(st.Dev), inode: st.Ino}, true
}

func incusPeerCredentials(conn *net.UnixConn) (int32, *os.File, bool) {
	if conn == nil {
		return 0, nil, false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, nil, false
	}
	var pid int32
	fd := -1
	err = raw.Control(func(s uintptr) {
		creds, err := unix.GetsockoptUcred(int(s), unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || creds.Uid != 0 || creds.Pid <= 1 {
			// Socket-activated or proxy listeners whose kernel peer is
			// systemd/root companion are not evidence of Incus process
			// ownership. Pin and corroborate the actual process instead.
			return
		}
		peer, err := unix.GetsockoptInt(int(s), unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err != nil || peer < 0 {
			return
		}
		unix.CloseOnExec(peer)
		pid, fd = creds.Pid, peer
	})
	if err != nil || fd < 0 || !currentPIDFD(fd) {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return 0, nil, false
	}
	return pid, os.NewFile(uintptr(fd), "incus-daemon-pidfd"), true
}

func incusSocketIdentity(path string) (localInodeIdentity, bool) {
	if !incusDirectoryPath(path) {
		return localInodeIdentity{}, false
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_PATH | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return localInodeIdentity{}, false
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Mode&unix.S_IFMT != unix.S_IFSOCK || st.Uid != 0 || st.Ino == 0 {
		return localInodeIdentity{}, false
	}
	return localInodeIdentity{uint64(st.Dev), st.Ino}, true
}

func dialLocalIncus(ctx context.Context, path string) (*net.UnixConn, error) {
	if ctx == nil || ctx.Err() != nil || !incusDirectoryPath(path) {
		return nil, ErrLocalDaemonCustody
	}
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, ErrLocalDaemonCustody
	}
	unixConn, ok := c.(*net.UnixConn)
	if !ok {
		_ = c.Close()
		return nil, ErrLocalDaemonCustody
	}
	return unixConn, nil
}

func incusDaemonRoot(pid int32) (localInodeIdentity, bool) {
	f, ok := openLocalIncusProc(pid, "root", unix.O_PATH|unix.O_DIRECTORY)
	if !ok {
		return localInodeIdentity{}, false
	}
	defer f.Close()
	return inodeIdentity(int(f.Fd()), unix.S_IFDIR)
}

// Initially authenticate an independently reviewed local daemon binary and
// verify that the observer sees the same process root and mount namespace.
// Do not infer this from a pathname or daemon's reported version. Review
// controls the approved executable digest and exact Incus state root. This
// does not independently prove the in-memory GARM route.
func pinLocalIncusDaemon(ctx context.Context, daemonRoot string, expectedExecutable [32]byte) (*localIncusDaemon, error) {
	if ctx == nil || !localLeaseCurrent(ctx) || expectedExecutable == ([32]byte{}) || !incusDirectoryPath(daemonRoot) {
		return nil, ErrLocalDaemonCustody
	}
	// Opening the state directory without following symlinks constrains the
	// topology before dialing its fixed direct listener path.
	state, ok := openIncusDirectory(daemonRoot)
	if !ok {
		return nil, ErrLocalDaemonCustody
	}
	defer state.Close()
	path := daemonRoot + "/unix.socket"
	socket, ok := incusSocketIdentity(path)
	if !ok {
		return nil, ErrLocalDaemonCustody
	}
	conn, err := dialLocalIncus(ctx, path)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	pid, life, ok := incusPeerCredentials(conn)
	if !ok {
		return nil, ErrLocalDaemonCustody
	}
	return pinLocalIncusExecutable(ctx, pid, life, path, socket, expectedExecutable, false)
}

// pinLocalIncusExecutable owns life, including on refusal. It binds the
// executable, daemon root and mount namespace to a supervisor-selected live
// process. The socket writer still must be observed through its supported
// kernel transport: direct SO_PEERCRED or per-fragment stream credentials.
func pinLocalIncusExecutable(ctx context.Context, pid int32, life *os.File, path string, socket localInodeIdentity,
	expectedExecutable [32]byte, systemdSocket bool) (*localIncusDaemon, error) {
	if life == nil {
		return nil, ErrLocalDaemonCustody
	}
	pinned := false
	defer func() {
		if !pinned {
			_ = life.Close()
		}
	}()
	if pid <= 1 || !localLeaseCurrent(ctx) || !currentHeldPIDFD(life) || expectedExecutable == ([32]byte{}) {
		return nil, ErrLocalDaemonCustody
	}

	exe, ok := openLocalIncusProc(pid, "exe", unix.O_RDONLY|unix.O_NONBLOCK)
	if !ok {
		return nil, ErrLocalDaemonCustody
	}
	defer exe.Close()
	fileID, ok := inodeIdentity(int(exe.Fd()), unix.S_IFREG)
	var st unix.Stat_t
	if !ok || unix.Fstat(int(exe.Fd()), &st) != nil || st.Uid != 0 || st.Mode&0o022 != 0 || st.Mode&0o111 == 0 ||
		st.Size <= 0 || st.Size > incusMaxDaemonExecutableBytes {
		return nil, ErrLocalDaemonCustody
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(exe, st.Size+1))
	var digest [32]byte
	copy(digest[:], hash.Sum(nil))
	if err != nil || n != st.Size || digest != expectedExecutable {
		return nil, ErrLocalDaemonCustody
	}

	ns, ok := localIncusProcNamespace(pid)
	root, rootOK := incusDaemonRoot(pid)
	if !ok || !rootOK {
		return nil, ErrLocalDaemonCustody
	}
	d := &localIncusDaemon{pid: pid, pidfd: life, exe: fileID, root: root, ns: ns, socketPath: path, socket: socket, systemdSocket: systemdSocket}
	if !d.current(ctx) {
		return nil, ErrLocalDaemonCustody
	}
	pinned = true
	return d, nil
}

func (d *localIncusDaemon) close() {
	if d != nil && d.pidfd != nil {
		_ = d.pidfd.Close()
	}
}

func (d *localIncusDaemon) current(ctx context.Context) bool {
	if d == nil || d.pidfd == nil || ctx == nil || !localLeaseCurrent(ctx) || !currentHeldPIDFD(d.pidfd) {
		return false
	}
	local, localNS, ok := openLocalMountNS()
	if !ok {
		return false
	}
	defer local.Close()
	if localNS != d.ns {
		return false
	}
	peerNS, ok := localIncusProcNamespace(d.pid)
	root, rootOK := localRootIdentity()
	peerRoot, peerRootOK := incusDaemonRoot(d.pid)
	if !ok || peerNS != d.ns || !rootOK || root != d.root || !peerRootOK || peerRoot != d.root {
		return false
	}
	exe, ok := openLocalIncusProc(d.pid, "exe", unix.O_PATH)
	if !ok {
		return false
	}
	defer exe.Close()
	id, ok := inodeIdentity(int(exe.Fd()), unix.S_IFREG)
	socket, socketOK := incusSocketIdentity(d.socketPath)
	return ok && id == d.exe && socketOK && socket == d.socket && currentHeldPIDFD(d.pidfd) && localLeaseCurrent(ctx)
}

func (d *localIncusDaemon) dial(ctx context.Context, _, _ string) (net.Conn, error) {
	if !d.current(ctx) {
		return nil, ErrLocalDaemonCustody
	}
	conn, err := dialLocalIncus(ctx, d.socketPath)
	if err != nil {
		return nil, err
	}
	pid, life, ok := incusPeerCredentials(conn)
	if ok {
		_ = life.Close()
	}
	// A PID can only be reused after the original pidfd signals; require
	// the original lifetime to cover this fresh socket's peer observation.
	if !ok || pid != d.pid || !d.current(ctx) {
		_ = conn.Close()
		return nil, ErrLocalDaemonCustody
	}
	return conn, nil
}
