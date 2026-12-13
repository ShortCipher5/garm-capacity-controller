//go:build linux

// Package dircapsule implements the disposable guarded-dir capsule and its
// fixed private relay. The stage has no signing or host network credentials.
package dircapsule

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeimage"
	"golang.org/x/sys/unix"
)

const (
	StagePath   = "/" + nativeimage.DirCapsuleStage
	NativePath  = "/usr/libexec/incus/incusd"
	ControlPath = "/run/garm-dir-capsule-bootstrap.sock"
	StoragePath = "/" + nativeimage.DirCapsuleState
	SocketPath  = StoragePath + "/incus/unix.socket"
)

var ErrAttachment = errors.New("exclusive dir capsule attachment unavailable; preserve original")

type linkSpec struct {
	Bridge          string `json:"bridge"`
	BrokerPrefix    string `json:"broker_prefix"`
	Port            uint16 `json:"port"`
	NativeSHA256    string `json:"native_sha256"`
	AppArmorProfile string `json:"apparmor_profile,omitempty"`
}

func privateIPv4(s string) bool {
	ip, err := netip.ParseAddr(s)
	return err == nil && ip.Is4() && ip.IsPrivate() && ip.String() == s
}

func (s linkSpec) address() string {
	p, err := netip.ParsePrefix(s.BrokerPrefix)
	if err != nil || !privateIPv4(p.Addr().String()) || p.Bits() != 30 ||
		p.String() != s.BrokerPrefix || p.Masked().Addr().Next() != p.Addr() || s.Port < 1024 ||
		s.Bridge != "garmintake0" || !digest(s.NativeSHA256) {
		return ""
	}
	return net.JoinHostPort(p.Addr().String(), strconv.Itoa(int(s.Port)))
}

func digest(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == 32 && hex.EncodeToString(b) == s && !bytes.Equal(b, make([]byte, 32))
}

func peerCredentials(c *net.UnixConn) (*unix.Ucred, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return nil, err
	}
	var cred *unix.Ucred
	var opErr error
	if err := raw.Control(func(fd uintptr) {
		cred, opErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return nil, err
	}
	return cred, opErr
}

func verifyFile(file *os.File, pin string) error {
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() <= 0 || st.Size() > 128<<20 || st.Mode().Perm()&0022 != 0 ||
		st.Mode().Perm()&0111 == 0 || !digest(pin) {
		return ErrAttachment
	}
	h := sha256.New()
	if n, err := io.Copy(h, io.LimitReader(file, st.Size()+1)); err != nil || n != st.Size() || hex.EncodeToString(h.Sum(nil)) != pin {
		return ErrAttachment
	}
	return nil
}

func prepareNativeState(root string) error {
	entries, err := os.ReadDir(root)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "incus", "tmp", "pool":
			// Checked below after the validated paths are opened.
		case "lost+found":
			path := filepath.Join(root, entry.Name())
			info, err := os.Lstat(path)
			if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
				return ErrAttachment
			}
			lost, err := os.ReadDir(path)
			if err != nil || len(lost) != 0 {
				return ErrAttachment
			}
		default:
			return ErrAttachment
		}
	}

	for _, name := range []string{"incus", "tmp", "pool"} {
		path := filepath.Join(root, name)
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return err
		}
		info, err := os.Lstat(path)
		if err != nil || info.Mode() != os.ModeDir|0700 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return ErrAttachment
		}
		entries, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, entry := range entries {
			if name != "incus" || (entry.Name() != "server.crt" && entry.Name() != "server.key") {
				return ErrAttachment
			}
			cert, err := os.Lstat(filepath.Join(path, entry.Name()))
			if err != nil || !cert.Mode().IsRegular() || cert.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) ||
				cert.Mode().Perm()&0022 != 0 || entry.Name() == "server.key" && cert.Mode().Perm()&0077 != 0 {
				return ErrAttachment
			}
		}
	}
	return nil
}

// RunStage is PID1 in the approved nspawn image. No workload or native daemon
// starts until the host guardian has taken the only TCP listener descriptor
// and made the durable one-use attachment record. The capsule has no veth
// export: its bridge and listener exist exclusively in the private netns.
func RunStage() error {
	if os.Getpid() != 1 || os.Geteuid() != 0 || len(os.Args) != 1 {
		return ErrAttachment
	}
	if netifs, err := net.Interfaces(); err != nil || len(netifs) != 1 || netifs[0].Name != "lo" {
		return fmt.Errorf("check fresh capsule network namespace: %w", ErrAttachment)
	}
	control, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: ControlPath, Net: "unix"})
	if err != nil {
		return fmt.Errorf("connect paused capsule control socket: %w", err)
	}
	defer control.Close()
	cred, err := peerCredentials(control)
	if err != nil || cred == nil || cred.Pid != 0 || cred.Uid != 65534 {
		return ErrAttachment
	}
	if err := control.SetDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	buf := bufio.NewReaderSize(control, 4096)
	line, err := buf.ReadSlice('\n')
	var spec linkSpec
	if err != nil || json.Unmarshal(line, &spec) != nil || spec.address() == "" {
		return ErrAttachment
	}
	native, err := os.Open(NativePath)
	if err != nil {
		return err
	}
	defer native.Close()
	if err := verifyFile(native, spec.NativeSHA256); err != nil {
		return err
	}
	if spec.AppArmorProfile != "" {
		if !validAppArmorName(spec.AppArmorProfile) {
			return ErrAttachment
		}
		attr, err := os.OpenFile("/proc/self/attr/apparmor/current", os.O_WRONLY, 0)
		if err != nil {
			return fmt.Errorf("open AppArmor transition on paused PID: %w", err)
		}
		_, err = io.WriteString(attr, "changeprofile "+spec.AppArmorProfile)
		closeErr := attr.Close()
		if err != nil || closeErr != nil {
			return fmt.Errorf("enter commissioned AppArmor profile before daemon exec: %w", errors.Join(err, closeErr))
		}
	}
	if err := restrictCapsuleSockets(); err != nil {
		return err
	}
	for _, op := range [][]string{
		{"link", "add", "name", spec.Bridge, "type", "bridge"},
		{"address", "add", spec.BrokerPrefix, "dev", spec.Bridge},
		{"link", "set", "dev", spec.Bridge, "up"},
	} {
		cmd := exec.Command("/"+nativeimage.DirCapsuleIP, op...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin", "LANG=C"}
		if output, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("capsule ip %v (CAP_NET_ADMIN in capsule netns): %w: %.160s", op, err, output)
		}
	}
	listener, err := net.ListenTCP("tcp4", net.TCPAddrFromAddrPort(netip.MustParseAddrPort(spec.address())))
	if err != nil {
		return fmt.Errorf("bind private relay listener: %w", err)
	}
	file, err := listener.File()
	listener.Close()
	if err != nil {
		return err
	}
	n, oob, err := control.WriteMsgUnix([]byte{'L'}, unix.UnixRights(int(file.Fd())), nil)
	file.Close()
	if err != nil || n != 1 || oob == 0 {
		return ErrAttachment
	}
	release, err := buf.ReadSlice('\n')
	if err != nil || string(release) != "exec\n" || buf.Buffered() != 0 {
		return ErrAttachment
	}
	control.Close()
	if err := prepareNativeState(StoragePath); err != nil {
		return fmt.Errorf("prepare fresh idmapped ext4 state (no existing daemon database or pool): %w", err)
	}
	if err := unix.CloseRange(3, ^uint(0), unix.CLOSE_RANGE_CLOEXEC); err != nil {
		return err
	}
	return syscall.Exec(fmt.Sprintf("/proc/self/fd/%d", native.Fd()), []string{"incusd", "--group=root"},
		[]string{"PATH=" + nativeimage.DirCapsuleNativePATH, "LANG=C", "INCUS_DIR=" + StoragePath + "/incus", "TMPDIR=" + StoragePath + "/tmp", "INCUS_EXEC_PATH=/proc/self/exe"})
}

func validAppArmorName(s string) bool {
	if len(s) == 0 || len(s) > 128 || s == "." || s == ".." {
		return false
	}
	for _, c := range s {
		if c != '-' && c != '_' && c != '.' && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}
