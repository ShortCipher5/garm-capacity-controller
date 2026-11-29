package remotedisktelemetry

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// pinPackagedIncusDaemon accepts an independently checked MainPID from the
// local authorized supervisor and the reviewed packaged Incus executable.
// A PID1-owned activation listener provides topology, not writer identity.
// The route is still unverified until every response byte is attributed to
// the selected live Incus process by the recvmsg wrapper.
func pinPackagedIncusDaemon(ctx context.Context, daemonRoot string, mainPID int32, expectedExecutable [32]byte) (*localIncusDaemon, error) {
	if ctx == nil || !localLeaseCurrent(ctx) || !incusDirectoryPath(daemonRoot) ||
		mainPID <= 1 || expectedExecutable == ([32]byte{}) {
		return nil, ErrLocalDaemonCustody
	}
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
	fd, err := unix.PidfdOpen(int(mainPID), 0)
	if err != nil {
		return nil, ErrLocalDaemonCustody
	}
	return pinLocalIncusExecutable(ctx, mainPID, os.NewFile(uintptr(fd), "incus-systemd-main-pidfd"),
		path, socket, expectedExecutable, true)
}

// Set both options after an unnamed connect and before sending the HTTP
// request. Before connect Linux would give the client an abstract address
// (unix_stream_connect's autobind), which Incus does not authenticate as its
// local Unix API. Missing or unsupported options never fall back to a read
// that lacks actual response-writer credentials.
func configureIncusWriterCredentials(conn *net.UnixConn, systemd bool) bool {
	if conn == nil {
		return false
	}
	raw, err := conn.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		if systemd {
			peer, err := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			if err != nil || peer.Pid != 1 || peer.Uid != 0 {
				return
			}
		}
		if unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSCRED, 1) != nil ||
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PASSPIDFD, 1) != nil {
			return
		}
		ok = true
	})
	return err == nil && ok
}

func (d *localIncusDaemon) dialSystemdIncus(connect, route context.Context) (net.Conn, error) {
	if d == nil || !d.systemdSocket || !d.current(connect) || !d.current(route) {
		return nil, ErrLocalDaemonCustody
	}
	conn, err := dialLocalIncus(connect, d.socketPath)
	if err != nil {
		return nil, err
	}
	if !configureIncusWriterCredentials(conn, true) || !d.current(connect) || !d.current(route) {
		_ = conn.Close()
		return nil, ErrLocalDaemonCustody
	}
	return &incusWriterConn{Conn: conn, socket: conn, pid: d.pid, uid: 0, current: func() bool { return d.current(route) }}, nil
}

// incusWriterConn is intentionally never a raw or buffered Unix reader. At
// Linux v6.12 unix_stream_read_generic will not combine fragments from
// different skb writer credentials when either receive option is active;
// every partial read obtains SCM_CREDENTIALS and SCM_PIDFD for *those bytes*.
// A retained live original pidfd fences PID reuse across reads/reconnects.
// Root on the host is already trusted; this does not attest against root.
type incusWriterConn struct {
	net.Conn
	socket  *net.UnixConn
	pid     int32
	uid     uint32
	current func() bool
}

const incusWriterChunkMax = 16 << 10

func (c *incusWriterConn) Read(dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, nil
	}
	if c.current == nil || !c.current() {
		_ = c.Close()
		return 0, ErrLocalDaemonCustody
	}
	nMax := min(len(dst), incusWriterChunkMax)
	var scratch [incusWriterChunkMax]byte
	oob := make([]byte, unix.CmsgSpace(unix.SizeofUcred)+unix.CmsgSpace(4))
	n, support, flags, _, err := c.socket.ReadMsgUnix(scratch[:nMax], oob)
	if support < 0 || support > len(oob) {
		_ = c.Close()
		return 0, ErrLocalDaemonCustody
	}
	ok := exactIncusWriter(oob[:support], flags, c.pid, c.uid)
	// On an empty read Linux may supply a placeholder SCM_CREDENTIALS
	// with PID 0 but no pidfd. It carries no bytes; don't mistake it for
	// authenticated data or turn an ordinary EOF into a synthetic body.
	if errors.Is(err, io.EOF) && n == 0 && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC|unix.MSG_OOB) == 0 && c.current() {
		return 0, io.EOF
	}
	if err != nil || n <= 0 || n > nMax || !ok || !c.current() {
		_ = c.Close()
		return 0, ErrLocalDaemonCustody
	}
	copy(dst, scratch[:n])
	return n, nil
}

func exactIncusWriter(raw []byte, flags int, expectedPID int32, expectedUID uint32) bool {
	messages, err := unix.ParseSocketControlMessage(raw)
	ok := err == nil && flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC|unix.MSG_OOB) == 0 && expectedPID > 1
	var creds, pidfd bool
	for i := range messages {
		msg := &messages[i]
		if msg.Header.Level != unix.SOL_SOCKET {
			ok = false
			continue
		}
		switch msg.Header.Type {
		case unix.SCM_CREDENTIALS:
			u, err := unix.ParseUnixCredentials(msg)
			if creds || err != nil || u == nil || u.Pid != expectedPID || u.Uid != expectedUID {
				ok = false
			}
			creds = true
		case unix.SCM_PIDFD:
			// This cmsg is kernel-created on receive for the same skb
			// writer, not a descriptor userspace may send in its place.
			if len(msg.Data) != 4 {
				ok = false
				continue
			}
			fd := int(int32(binary.NativeEndian.Uint32(msg.Data)))
			if pidfd || fd < 0 || !currentPIDFD(fd) {
				ok = false
			}
			if fd >= 0 {
				_ = unix.Close(fd)
			}
			pidfd = true
		case unix.SCM_RIGHTS:
			// Never retain descriptors sent by the peer, including
			// failure and truncated ancillary data paths.
			fds, _ := unix.ParseUnixRights(msg)
			for _, fd := range fds {
				_ = unix.Close(fd)
			}
			ok = false
		default:
			ok = false
		}
	}
	return ok && creds && pidfd && len(messages) == 2
}
