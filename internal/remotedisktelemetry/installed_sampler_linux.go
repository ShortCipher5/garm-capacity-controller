package remotedisktelemetry

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"net"
	"os"
	"runtime"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const localOwnerProofFD = 4

// The installed sender must start without ambient privilege. This
// preflight checks real/effective credentials and the current locked kernel
// thread, not environment variables or a claimed user name. In Linux ambient
// capabilities are a subset of both permitted and inheritable capabilities.
func isolatedLocalSampler() bool {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if os.Getuid() == 0 || os.Geteuid() == 0 || os.Getgid() == 0 || os.Getegid() == 0 ||
		os.Getuid() != os.Geteuid() || os.Getgid() != os.Getegid() {
		return false
	}
	groups, err := os.Getgroups()
	if err != nil {
		return false
	}
	for _, group := range groups {
		if group != os.Getegid() {
			return false
		}
	}
	nnp, err := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if err != nil || nnp != 1 {
		return false
	}
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	data := [2]unix.CapUserData{}
	if unix.Capget(&hdr, &data[0]) != nil {
		return false
	}
	for _, bits := range data {
		if bits.Effective != 0 || bits.Permitted != 0 || bits.Inheritable != 0 {
			return false
		}
	}
	return true
}

type localSamplerDescriptors struct {
	directory *os.File
	connect   *net.UnixConn
}

// Validate both inherited FDs before opening configuration or duplicating
// either descriptor. This admits only an already-open read-only
// directory and an unnamed connected Unix SOCK_SEQPACKET pair. Identity and
// current custody still need independent checks. A mere socket of the right
// type is never a stock allocation proof.
func inspectLocalSamplerDescriptors(directory, proof int) bool {
	if directory < 3 || proof < 3 || directory == proof {
		return false
	}
	var dir, conn unix.Stat_t
	if unix.Fstat(directory, &dir) != nil || dir.Mode&unix.S_IFMT != unix.S_IFDIR || dir.Ino == 0 ||
		unix.Fstat(proof, &conn) != nil || conn.Mode&unix.S_IFMT != unix.S_IFSOCK {
		return false
	}
	mode, err := unix.FcntlInt(uintptr(directory), unix.F_GETFL, 0)
	if err != nil || mode&unix.O_ACCMODE != unix.O_RDONLY {
		return false
	}
	domain, derr := unix.GetsockoptInt(proof, unix.SOL_SOCKET, unix.SO_DOMAIN)
	kind, kerr := unix.GetsockoptInt(proof, unix.SOL_SOCKET, unix.SO_TYPE)
	return derr == nil && domain == unix.AF_UNIX && kerr == nil && kind == unix.SOCK_SEQPACKET &&
		unnamedLocalSamplerAddress(proof, unix.SYS_GETSOCKNAME) && unnamedLocalSamplerAddress(proof, unix.SYS_GETPEERNAME)
}

func unnamedLocalSamplerAddress(fd int, operation uintptr) bool {
	var addr unix.RawSockaddrUnix
	length := uint32(unsafe.Sizeof(addr))
	_, _, errno := syscall.Syscall(operation, uintptr(fd), uintptr(unsafe.Pointer(&addr)), uintptr(unsafe.Pointer(&length)))
	// Linux reports unnamed Unix endpoints with only the address family.
	// In particular, a one-NUL-byte abstract name is not unnamed: x/sys
	// presents both addresses as "@", discarding the distinguishing length.
	return errno == 0 && addr.Family == unix.AF_UNIX && length == uint32(unsafe.Offsetof(addr.Path))
}

// Only the checked pair is adopted. A refusal before describing both does
// not close unrelated inputs. An accepted FD 4 becomes a Go-owned duplicate
// and the raw inherited socket is immediately closed.
func adoptLocalSamplerDescriptors(directory, proof int) (*localSamplerDescriptors, error) {
	if !inspectLocalSamplerDescriptors(directory, proof) {
		return nil, ErrLocalStartup
	}
	unix.CloseOnExec(directory)
	unix.CloseOnExec(proof)
	dirFile := os.NewFile(uintptr(directory), "reviewed-runner-directory")
	raw := os.NewFile(uintptr(proof), "inherited-custody-owner")
	conn, err := net.FileConn(raw)
	_ = raw.Close()
	if err != nil {
		_ = dirFile.Close()
		return nil, ErrLocalStartup
	}
	local, ok := conn.(*net.UnixConn)
	if !ok || !seqpacket(local, func(int) bool { return true }) {
		_ = conn.Close()
		_ = dirFile.Close()
		return nil, ErrLocalStartup
	}
	return &localSamplerDescriptors{directory: dirFile, connect: local}, nil
}

func (p *localSamplerDescriptors) close() {
	_ = p.connect.Close()
	_ = p.directory.Close()
}

// Start the private sender only after independent gateway birth and live
// parent-daemon custody agree on the complete incarnation and reviewed mount.
func (p *localSamplerDescriptors) qualify(ctx context.Context, review localReview) error {
	lease, cancel := context.WithDeadline(ctx, review.until)
	defer cancel()
	// Reject the wrong kernel parent before private files or network access.
	pid, peer := heldProofOwner(p.connect, 0)
	if pid == nil {
		return ErrLocalDaemonCustody
	}
	defer pid.Close()
	if peer.Pid <= 1 || peer.Pid != int32(os.Getppid()) {
		return ErrLocalDaemonCustody
	}
	if !currentLocalDirectoryMount(lease, p.directory, review) {
		return ErrLocalStartup
	}
	reader, ok := installedOriginalReader(review)
	if !ok {
		return ErrLocalDaemonCustody
	}
	ctxRead, clear := context.WithTimeout(lease, senderBudget)
	birth, ok := reader.read(ctxRead)
	clear()
	if !ok || birth.ServerSPKI != review.scope.HostFingerprint {
		return ErrLocalDaemonCustody
	}
	review.originalID = receiptDigest(birth)
	owner, err := openPrivilegedLocalCustodyLease(lease, p.connect, review)
	if err != nil {
		return ErrLocalDaemonCustody
	}
	defer owner.close()
	owner.originalCurrent = func(ctx context.Context) bool { now, ok := reader.read(ctx); return ok && now == birth }
	if !owner.current(lease) {
		return ErrLocalDaemonCustody
	}
	trust, e := securefiles.LoadTLS(securefiles.TLSFiles{CA: localReviewRoot + "/display-ca.pem", Certificate: localReviewRoot + "/display-cert.pem", Key: localReviewRoot + "/display-key.pem"})
	if e != nil || !time.Now().UTC().Before(review.until) {
		return ErrLocalStartup
	}
	// Transfer the directory to the collector; the holder's Close is idempotent.
	return localServeLease(lease, p.directory, review, trust, owner, (&net.ListenConfig{}).Listen)
}
