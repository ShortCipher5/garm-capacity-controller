package remotedisktelemetry

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/sys/unix"
)

// An unnamed, inherited Unix sequence-packet channel conveys a fresh positive
// verdict from the separately authorized local custody owner. It conveys no
// privileged daemon FD, selector, secret, arbitrary request, or raw metadata.
// A scope digest binds the complete separately reviewed local startup record.
const (
	custodyRequestTag = "RDCQ"
	custodyReplyTag   = "RDCP"
	custodyDigestAt   = 4
	custodyNonceAt    = custodyDigestAt + sha256.Size
	custodyFrame      = custodyNonceAt + sha256.Size
	custodyWatch      = 200 * time.Millisecond
)

type localCustodyLease struct {
	lifetime context.Context
	cancel   context.CancelFunc
	conn     *net.UnixConn
	owner    *os.File
	peer     unix.Ucred
	review   localReview
	digest   [sha256.Size]byte
	once     sync.Once
	busy     atomic.Bool
	// Installed-only, independent gateway read made by the unprivileged sampler.
	originalCurrent func(context.Context) bool
}

func custodyReviewDigest(review localReview, now time.Time) ([sha256.Size]byte, bool) {
	raw, err := json.Marshal(localReviewDocument{
		Kind: "reviewed-local-runner-disk/v1", Scope: projectScope(review.scope), DirectoryInode: review.inode,
		ExpiresAt: review.until.UTC().Format(time.RFC3339Nano), ServerKey: hex.EncodeToString(review.serverKey[:]),
		ClientKey: hex.EncodeToString(review.clientKey[:]),
	})
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	parsed, ok := parseLocalReview(raw, now)
	if !ok || parsed.scope != review.scope || parsed.inode != review.inode || !parsed.until.Equal(review.until) ||
		parsed.serverKey != review.serverKey || parsed.clientKey != review.clientKey {
		return [sha256.Size]byte{}, false
	}
	if review.originalID != ([32]byte{}) {
		raw = append(append(raw, 0), review.originalID[:]...)
	}
	return sha256.Sum256(raw), true
}

func seqpacket(conn *net.UnixConn, apply func(int) bool) bool {
	if conn == nil || apply == nil {
		return false
	}
	// Disallow named socket/address discovery and arbitrary use of a Unix
	// stream or datagram service. Production ownership is a pre-created pair.
	for _, addr := range []net.Addr{conn.LocalAddr(), conn.RemoteAddr()} {
		ua, ok := addr.(*net.UnixAddr)
		if !ok || ua == nil || (ua.Name != "" && ua.Name != "@") {
			return false
		}
	}
	sc, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = sc.Control(func(fd uintptr) {
		kind, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TYPE)
		ok = err == nil && kind == unix.SOCK_SEQPACKET && apply(int(fd))
	})
	return err == nil && ok
}

func heldProofOwner(conn *net.UnixConn, uid uint32) (*os.File, unix.Ucred) {
	fd := -1
	var expected unix.Ucred
	ok := seqpacket(conn, func(socket int) bool {
		peer, err := unix.GetsockoptUcred(socket, unix.SOL_SOCKET, unix.SO_PEERCRED)
		if err != nil || peer.Uid != uid || peer.Pid <= 1 {
			return false
		}
		fd, err = unix.GetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_PEERPIDFD)
		if err != nil || fd < 0 {
			return false
		}
		unix.CloseOnExec(fd)
		// The socketpair peer credentials describe whoever originally
		// created it. Also require kernel credentials on each reply;
		// handing the owner endpoint off cannot preserve its authority.
		expected = *peer
		return currentPIDFD(fd) && unix.SetsockoptInt(socket, unix.SOL_SOCKET, unix.SO_PASSCRED, 1) == nil
	})
	if !ok {
		if fd >= 0 {
			_ = unix.Close(fd)
		}
		return nil, unix.Ucred{}
	}
	return os.NewFile(uintptr(fd), "reviewed-custody-owner-pidfd"), expected
}

func openLocalCustodyLease(ctx context.Context, conn *net.UnixConn, review localReview, expectedOwnerUID uint32) (*localCustodyLease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrLocalDaemonCustody
	}
	digest, ok := custodyReviewDigest(review, time.Now().UTC())
	if !ok {
		return nil, ErrLocalDaemonCustody
	}
	owner, peer := heldProofOwner(conn, expectedOwnerUID)
	if owner == nil {
		return nil, ErrLocalDaemonCustody
	}
	lifetime, cancel := context.WithDeadline(ctx, review.until)
	x := &localCustodyLease{lifetime: lifetime, cancel: cancel, conn: conn, owner: owner, peer: peer, review: review, digest: digest}
	if !x.alive() {
		x.close()
		return nil, ErrLocalDaemonCustody
	}
	go x.watch()
	return x, nil
}

// A packaged service can obtain this type only as the dedicated non-root
// child of the separate root custody owner. It must still be installed with
// no Incus socket or credentials and no inherited FDs beyond the reviewed
// directory and one side of the fixed proof socketpair.
type localPrivilegedCustodyLease struct{ *localCustodyLease }

func openPrivilegedLocalCustodyLease(ctx context.Context, conn *net.UnixConn, review localReview) (*localPrivilegedCustodyLease, error) {
	if os.Getuid() == 0 || os.Geteuid() == 0 || os.Getgid() == 0 || os.Getegid() == 0 {
		return nil, ErrLocalDaemonCustody
	}
	groups, err := os.Getgroups()
	if err != nil {
		return nil, ErrLocalDaemonCustody
	}
	for _, g := range groups {
		if g != os.Getegid() {
			return nil, ErrLocalDaemonCustody
		}
	}
	lease, err := openLocalCustodyLease(ctx, conn, review, 0)
	if err != nil {
		return nil, err
	}
	parent := os.Getppid()
	if parent <= 1 || lease.peer.Pid != int32(parent) || lease.peer.Pid == int32(os.Getpid()) {
		lease.close()
		return nil, ErrLocalDaemonCustody
	}
	return &localPrivilegedCustodyLease{lease}, nil
}

func (x *localCustodyLease) close() {
	if x != nil {
		x.once.Do(func() {
			x.cancel()
			_ = x.conn.Close()
			_ = x.owner.Close()
		})
	}
}

func (x *localCustodyLease) alive() bool {
	if x == nil || !localLeaseCurrent(x.lifetime) || !currentHeldPIDFD(x.owner) {
		return false
	}
	return seqpacket(x.conn, func(fd int) bool {
		p := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLRDHUP}}
		n, err := unix.Poll(p, 0)
		return err == nil && n == 0 && p[0].Revents == 0
	})
}

func (x *localCustodyLease) watch() {
	t := time.NewTicker(custodyWatch)
	defer t.Stop()
	defer x.close()
	for {
		select {
		case <-x.lifetime.Done():
			return
		case <-t.C:
			if !x.alive() {
				return
			}
		}
	}
}

func makeCustodyFrame(tag string, digest, nonce [sha256.Size]byte) [custodyFrame]byte {
	var p [custodyFrame]byte
	copy(p[:custodyDigestAt], tag)
	copy(p[custodyDigestAt:custodyNonceAt], digest[:])
	copy(p[custodyNonceAt:], nonce[:])
	return p
}

func readCustodyPacket(conn *net.UnixConn) ([custodyFrame]byte, bool) {
	var p [custodyFrame]byte
	n, oobn, flags, _, err := conn.ReadMsgUnix(p[:], nil)
	return p, err == nil && n == len(p) && oobn == 0 && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) == 0
}

func readCustodyReply(conn *net.UnixConn, expected unix.Ucred) ([custodyFrame]byte, bool) {
	var p [custodyFrame]byte
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred))
	n, oobn, flags, _, err := conn.ReadMsgUnix(p[:], oob)
	if err != nil || oobn < 0 || oobn > len(oob) {
		return [custodyFrame]byte{}, false
	}
	control, parseErr := unix.ParseSocketControlMessage(oob[:oobn])
	// Never retain a received descriptor, even if a misconfigured owner
	// sends unexpected ancillary data. The kernel closes any extra
	// descriptors beyond the supplied control buffer.
	for _, msg := range control {
		if msg.Header.Level == unix.SOL_SOCKET && msg.Header.Type == unix.SCM_RIGHTS {
			fds, _ := unix.ParseUnixRights(&msg)
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
		}
	}
	if n != len(p) || oobn != len(oob) || flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 || parseErr != nil || len(control) != 1 {
		return [custodyFrame]byte{}, false
	}
	observed, err := unix.ParseUnixCredentials(&control[0])
	return p, err == nil && observed != nil && *observed == expected
}

func writeCustodyPacket(conn *net.UnixConn, p [custodyFrame]byte) bool {
	n, oobn, err := conn.WriteMsgUnix(p[:], nil, nil)
	return err == nil && n == len(p) && oobn == 0
}

func custodyReadDeadline(ctx, lease context.Context, max time.Duration) time.Time {
	end := time.Now().UTC().Add(max)
	for _, c := range []context.Context{ctx, lease} {
		if deadline, ok := c.Deadline(); ok && deadline.Before(end) {
			end = deadline
		}
	}
	return end
}

func (x *localCustodyLease) current(ctx context.Context) bool {
	if x == nil || ctx == nil || ctx.Err() != nil || !x.busy.CompareAndSwap(false, true) {
		return false
	}
	defer x.busy.Store(false)
	success := false
	defer func() {
		if !success {
			// A failed exchange leaves uncertain packet alignment. Never
			// reuse it or reestablish on the same lease.
			x.close()
		}
	}()
	if !x.alive() {
		return false
	}
	end := custodyReadDeadline(ctx, x.lifetime, senderBudget)
	probe, clear := context.WithDeadline(ctx, end)
	defer clear()
	if x.originalCurrent != nil && !x.originalCurrent(probe) {
		return false
	}
	if x.conn.SetDeadline(end) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, x.close)
	defer stop()
	var nonce [sha256.Size]byte
	if _, err := rand.Read(nonce[:]); err != nil || nonce == ([sha256.Size]byte{}) {
		return false
	}
	if !writeCustodyPacket(x.conn, makeCustodyFrame(custodyRequestTag, x.digest, nonce)) {
		return false
	}
	got, ok := readCustodyReply(x.conn, x.peer)
	if !ok || got != makeCustodyFrame(custodyReplyTag, x.digest, nonce) || !x.alive() || ctx.Err() != nil || !time.Now().UTC().Before(end) {
		return false
	}
	success = true
	return true
}

// serveLocalProofOwner is the fixed narrow server owned by the trusted local
// supervisor, NOT an authority supplied by a route JSON file. The supervisor
// must compose verify from separately proven Incus + allocation provenance.
// It performs at most one in-flight observation, never echoes scope metadata,
// and closes permanently on unavailable proof or a malformed packet.
func serveLocalProofOwner(ctx context.Context, conn *net.UnixConn, review localReview, verify func(context.Context) bool) error {
	if ctx == nil || ctx.Err() != nil || verify == nil || !seqpacket(conn, func(int) bool { return true }) {
		return ErrLocalDaemonCustody
	}
	defer conn.Close()
	digest, ok := custodyReviewDigest(review, time.Now().UTC())
	if !ok {
		return ErrLocalDaemonCustody
	}
	life, cancel := context.WithDeadline(ctx, review.until)
	defer cancel()
	stop := context.AfterFunc(life, func() { _ = conn.Close() })
	defer stop()
	for localLeaseCurrent(life) {
		if conn.SetDeadline(review.until) != nil {
			return ErrLocalDaemonCustody
		}
		frame, ok := readCustodyPacket(conn)
		if !ok {
			return ErrLocalDaemonCustody
		}
		var nonce [sha256.Size]byte
		copy(nonce[:], frame[custodyNonceAt:])
		if nonce == ([sha256.Size]byte{}) || frame != makeCustodyFrame(custodyRequestTag, digest, nonce) {
			return ErrLocalDaemonCustody
		}
		end := custodyReadDeadline(life, life, senderBudget)
		request, clear := context.WithDeadline(life, end)
		valid := localLeaseCurrent(request) && conn.SetDeadline(end) == nil && verify(request) && localLeaseCurrent(request)
		if !valid || !writeCustodyPacket(conn, makeCustodyFrame(custodyReplyTag, digest, nonce)) {
			clear()
			return ErrLocalDaemonCustody
		}
		clear()
	}
	return ErrLocalDaemonCustody
}

// Fence both sides of a production descriptor sample. Crossing either
// boundary after revocation produces no measurement.
func collectWithLocalProof(lease *localCustodyLease, sample func(context.Context) (hostinventory.BoundDirFilesystemSample, bool)) func(context.Context) (hostinventory.BoundDirFilesystemSample, bool) {
	return func(ctx context.Context) (hostinventory.BoundDirFilesystemSample, bool) {
		if lease == nil {
			return hostinventory.BoundDirFilesystemSample{}, false
		}
		if sample == nil || !lease.current(ctx) {
			lease.close()
			return hostinventory.BoundDirFilesystemSample{}, false
		}
		result, ok := sample(ctx)
		if !ok || !lease.current(ctx) {
			lease.close()
			return hostinventory.BoundDirFilesystemSample{}, false
		}
		return result, true
	}
}
