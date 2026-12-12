//go:build linux

package dircapsule

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeids"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"golang.org/x/sys/unix"
)

type HostSpec struct {
	Nspawn          string `json:"nspawn"`
	NspawnSHA256    string `json:"nspawn_sha256"`
	RuntimeRoot     string `json:"runtime_root"`
	StageSHA256     string `json:"stage_sha256"`
	NativeSHA256    string `json:"native_sha256"`
	BrokerPrefix    string `json:"broker_prefix"`
	NativeHostname  string `json:"native_hostname,omitempty"`
	DaemonSlice     string `json:"daemon_slice,omitempty"`
	AppArmorProfile string `json:"apparmor_profile,omitempty"`
	BrokerPort      uint16 `json:"broker_port"`
}

func (s HostSpec) link() linkSpec {
	return linkSpec{Bridge: "garmintake0", BrokerPrefix: s.BrokerPrefix, Port: s.BrokerPort, NativeSHA256: s.NativeSHA256, AppArmorProfile: s.AppArmorProfile}
}

func (s HostSpec) BrokerAddress() string { return s.link().address() }

func safePath(path string) bool {
	return filepath.IsAbs(path) && filepath.Clean(path) == path && path != "/" && !strings.ContainsAny(path, ":\n\r\x00")
}

type capsule struct {
	pid       int
	processFD int
	peer      *net.UnixConn
	listener  *net.TCPListener
	netns     *os.File
	exited    <-chan struct{}
	mappedUID uint32
}

func (c *capsule) close() {
	c.peer.Close()
	c.listener.Close()
	c.netns.Close()
	unix.Close(c.processFD)
}

func (c *capsule) alive() bool {
	select {
	case <-c.exited:
		return false
	default:
	}
	fds := []unix.PollFd{{Fd: int32(c.processFD), Events: unix.POLLIN}}
	n, err := unix.Poll(fds, 0)
	return err == nil && n == 0
}

func rootExecutable(path, pin string) (*os.File, error) {
	if !safePath(path) {
		return nil, ErrAttachment
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), path)
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || verifyFile(f, pin) != nil {
		f.Close()
		return nil, ErrAttachment
	}
	return f, nil
}

func sameNamespace(a, b int) bool {
	var sa, sb unix.Stat_t
	return unix.Fstat(a, &sa) == nil && unix.Fstat(b, &sb) == nil && sa.Ino == sb.Ino && sa.Dev == sb.Dev
}

func receiveListener(control *net.UnixConn, namespace *os.File, address string) (*net.TCPListener, error) {
	var marker [1]byte
	oob := make([]byte, unix.CmsgSpace(16))
	n, oobN, flags, _, err := control.ReadMsgUnix(marker[:], oob)
	if err != nil {
		return nil, err
	}
	messages, err := unix.ParseSocketControlMessage(oob[:oobN])
	if err != nil {
		return nil, err
	}
	var fds []int
	defer func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	}()
	for _, msg := range messages {
		rights, err := unix.ParseUnixRights(&msg)
		if err != nil {
			return nil, err
		}
		fds = append(fds, rights...)
	}
	if flags&(unix.MSG_CTRUNC|unix.MSG_TRUNC) != 0 || n != 1 || marker[0] != 'L' || len(fds) != 1 {
		return nil, ErrAttachment
	}
	fd := fds[0]
	unix.CloseOnExec(fd)
	got, err := unix.IoctlRetInt(fd, unix.SIOCGSKNS)
	if err != nil {
		return nil, fmt.Errorf("SIOCGSKNS on passed listener (CAP_NET_ADMIN in socket netns): %w", err)
	}
	defer unix.Close(got)
	if !sameNamespace(got, int(namespace.Fd())) {
		return nil, ErrAttachment
	}
	file := os.NewFile(uintptr(fd), "capsule-tcp-listener")
	fds = nil
	defer file.Close()
	raw, err := net.FileListener(file)
	if err != nil {
		return nil, err
	}
	tcp, ok := raw.(*net.TCPListener)
	if !ok || tcp.Addr().String() != address {
		raw.Close()
		return nil, ErrAttachment
	}
	return tcp, nil
}

func holdChildNamespaces(pid int, uid, count uint64, stageSHA string) (*os.File, error) {
	root := fmt.Sprintf("/proc/%d", pid)
	want := fmt.Sprintf("0 %d %d", uid, count)
	for _, file := range []string{"uid_map", "gid_map"} {
		raw, err := os.ReadFile(filepath.Join(root, file))
		if err != nil || strings.Join(strings.Fields(string(raw)), " ") != want {
			return nil, ErrAttachment
		}
	}
	stage, err := os.Open(root + "/exe")
	if err != nil {
		return nil, err
	}
	err = verifyFile(stage, stageSHA)
	stage.Close()
	if err != nil {
		return nil, err
	}
	netns, err := os.Open(root + "/ns/net")
	if err != nil {
		return nil, err
	}
	child, err := os.Open(root + "/ns/user")
	if err != nil {
		netns.Close()
		return nil, err
	}
	defer child.Close()
	host, err := os.Open("/proc/self/ns/user")
	if err != nil {
		netns.Close()
		return nil, err
	}
	defer host.Close()
	owner, err := unix.IoctlRetInt(int(netns.Fd()), unix.NS_GET_USERNS)
	if err != nil {
		netns.Close()
		return nil, fmt.Errorf("NS_GET_USERNS on capsule netns: %w", err)
	}
	defer unix.Close(owner)
	if !sameNamespace(owner, int(child.Fd())) || sameNamespace(owner, int(host.Fd())) {
		netns.Close()
		return nil, ErrAttachment
	}
	return netns, nil
}

func nspawnArgs(s HostSpec, ids nativeids.Record, source, controlPath string) []string {
	// No --network-veth, host network namespace, uplink, host API socket,
	// imported settings, or caller-supplied extra command/mount arguments.
	args := []string{"systemd-nspawn", "--settings=no", "--register=no"}
	if s.DaemonSlice == "" {
		args = append(args, "--keep-unit")
	} else {
		args = append(args, "--slice="+s.DaemonSlice, "--hostname="+s.NativeHostname, "--tmpfs=/"+nativeimage.DirCapsuleBackingMask+":mode=000",
			"--drop-capability=CAP_DAC_READ_SEARCH,CAP_SYS_RAWIO,CAP_SYS_MODULE")
	}
	return append(args,
		"--private-users="+strconv.FormatUint(ids.UIDStart, 10)+":"+strconv.FormatUint(ids.Count, 10),
		"--private-users-ownership=map", "--private-network", "--read-only", "--console=passive",
		"--capability=CAP_NET_ADMIN", "--resolv-conf=off", "--timezone=off", "--link-journal=no",
		"--machine=dir-"+ids.BirthID[:28], "--directory="+s.RuntimeRoot,
		"--bind="+controlPath+":"+ControlPath+":norbind", "--bind="+source+":"+StoragePath+":norbind,idmap",
		StagePath)
}

func launchPaused(ctx context.Context, spec HostSpec, directory, source string, reservation nativeids.Reservation) (*capsule, error) {
	if ctx.Err() != nil || !safePath(spec.RuntimeRoot) || !safePath(directory) || !safePath(source) || spec.BrokerAddress() == "" {
		return nil, ErrAttachment
	}
	ids, err := reservation.Claim()
	if err != nil || ids.UIDStart != ids.GIDStart {
		return nil, ErrAttachment
	}
	bin, err := rootExecutable(spec.Nspawn, spec.NspawnSHA256)
	if err != nil {
		return nil, fmt.Errorf("pin systemd-nspawn: %w", err)
	}
	defer bin.Close()
	controlPath := filepath.Join(directory, "stage.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Net: "unix", Name: controlPath})
	if err != nil {
		return nil, err
	}
	listener.SetUnlinkOnClose(false)
	defer listener.Close()
	if err := os.Chown(controlPath, int(ids.UIDStart), int(ids.GIDStart)); err != nil {
		return nil, fmt.Errorf("chown stage control socket to reserved IDs (CAP_CHOWN): %w", err)
	}
	if err := os.Chmod(controlPath, 0600); err != nil {
		return nil, err
	}
	cmd := exec.Command("/proc/self/fd/3", nspawnArgs(spec, ids, source, controlPath)[1:]...)
	cmd.Args[0] = "systemd-nspawn"
	cmd.ExtraFiles = []*os.File{bin}
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C"}
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("start pinned nspawn with private network and user namespaces: %w", err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	if err := listener.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return nil, err
	}
	peer, err := listener.AcceptUnix()
	if err != nil {
		return nil, fmt.Errorf("wait for paused nspawn stage (private namespaces and idmapped ext4 bind): %w", err)
	}
	var fd = -1
	var netns *os.File
	attached := false
	defer func() {
		if !attached {
			peer.Close()
			if fd >= 0 {
				unix.Close(fd)
			}
			if netns != nil {
				netns.Close()
			}
		}
	}()
	cred, err := peerCredentials(peer)
	if err != nil || cred == nil || cred.Pid < 2 || uint64(cred.Uid) != ids.UIDStart || uint64(cred.Gid) != ids.GIDStart {
		return nil, ErrAttachment
	}
	pid := int(cred.Pid)
	fd, err = unix.PidfdOpen(pid, 0)
	if err != nil {
		return nil, err
	}
	netns, err = holdChildNamespaces(pid, ids.UIDStart, ids.Count, spec.StageSHA256)
	if err != nil {
		return nil, err
	}
	if err := peer.SetDeadline(time.Now().Add(25 * time.Second)); err != nil {
		return nil, err
	}
	if err := json.NewEncoder(peer).Encode(spec.link()); err != nil {
		return nil, err
	}
	relay, err := receiveListener(peer, netns, spec.BrokerAddress())
	if err != nil {
		return nil, fmt.Errorf("take private capsule listener: %w", err)
	}
	c := &capsule{pid: pid, processFD: fd, peer: peer, listener: relay, netns: netns, exited: exited, mappedUID: cred.Uid}
	if !c.alive() {
		relay.Close()
		return nil, ErrAttachment
	}
	attached = true
	return c, nil
}

func writeRecord(directory, name string, fields any) error {
	f, err := os.OpenFile(filepath.Join(directory, name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	writeErr := json.NewEncoder(f).Encode(fields)
	syncErr := f.Sync()
	closeErr := f.Close()
	if writeErr != nil || syncErr != nil || closeErr != nil {
		return ErrAttachment
	}
	return syncDir(directory)
}

func syncDir(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

func (c *capsule) release() error {
	if !c.alive() {
		return ErrAttachment
	}
	_, err := io.WriteString(c.peer, "exec\n")
	c.peer.Close()
	return err
}
