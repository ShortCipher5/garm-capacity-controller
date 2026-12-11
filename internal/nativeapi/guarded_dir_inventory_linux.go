//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"golang.org/x/sys/unix"
)

// ReadDirCapsuleInventory pins the measured daemon executable and pidfd,
// authenticates the peer for each local read, and verifies the exact native
// certificate, domain and scope on both sides of the complete native sample.
func ReadDirCapsuleInventory(ctx context.Context, a nativeidentity.DirAllocation, pid int, uid uint32, nativeSHA, lxcVersion string) (dirinventory.Generation, error) {
	var zero dirinventory.Generation
	if ctx == nil || !a.Valid() || !a.Staged() || pid <= 1 || uid == 0 || !validNativeDriverVersion(lxcVersion) || !hash(nativeSHA) {
		return zero, ErrNative
	}
	proc := strconv.Itoa(pid)
	exeInfo, err := os.Stat("/proc/" + proc + "/exe")
	if err != nil {
		return zero, ErrNative
	}
	st, ok := exeInfo.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 && st.Uid != uid {
		return zero, ErrNative
	}
	exe, info, err := pinDirDaemonExecutable(ctx, pid, st.Uid, nativeSHA)
	if err != nil {
		return zero, ErrNative
	}
	defer exe.Close()
	pidfd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		return zero, ErrNative
	}
	defer unix.Close(pidfd)
	live := func() bool {
		fds := []unix.PollFd{{Fd: int32(pidfd), Events: unix.POLLIN}}
		n, e := unix.Poll(fds, 0)
		return e == nil && n == 0 && matchesDirDaemonExecutable(pid, st.Uid, info)
	}
	socket := fmt.Sprintf("/proc/%d/root/var/lib/garm-dir-capsule/incus/unix.socket", pid)
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		if !live() {
			return nil, ErrNative
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		c, e := d.DialContext(ctx, "unix", socket)
		if e != nil {
			return nil, ErrNative
		}
		raw, e := c.(*net.UnixConn).SyscallConn()
		var u *unix.Ucred
		var peerErr error
		if e == nil {
			e = raw.Control(func(fd uintptr) { u, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		}
		if e != nil || peerErr != nil || u == nil || u.Uid != uid || int(u.Pid) != pid || !live() {
			c.Close()
			return nil, ErrNative
		}
		return c, nil
	}}
	defer tr.CloseIdleConnections()
	r := Client{http: &http.Client{Transport: tr, Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	verify := func() bool {
		raw, e := r.read(ctx, "/1.0")
		if e != nil || !protectedStartupListenersEmpty(raw) {
			return false
		}
		id, e := parsePinnedIncusIdentity(raw, a.DomainID, time.Now().UTC(), nativeidentity.DirIncusVersion, lxcVersion, a.NativeProject)
		return e == nil && id.ServerKey() == a.NativeServerKey && id.Origin() == a.NativeOrigin && id.Scope() == a.NativeScope
	}
	if !verify() {
		return zero, ErrNative
	}
	read := func(path string, dst any) error {
		raw, e := r.read(ctx, path)
		if e != nil {
			return e
		}
		m, e := object(raw)
		if e != nil {
			return e
		}
		kind, _ := field[string](m, "type")
		status, _ := field[int](m, "status_code")
		if kind != "sync" || status != 200 || len(m["metadata"]) == 0 || json.Unmarshal(m["metadata"], dst) != nil {
			return ErrNative
		}
		return nil
	}
	var projects []string
	if read("/1.0/projects", &projects) != nil || len(projects) != 1 || projects[0] != "/1.0/projects/default" {
		return zero, ErrNative
	}
	var instances []struct {
		Name, Project, Type string
		Status              int `json:"status_code"`
		Config              map[string]string
	}
	var operations map[string][]struct {
		ID, Project string
		Status      int `json:"status_code"`
		Resources   map[string][]string
	}
	if read("/1.0/instances?all-projects=true&recursion=1", &instances) != nil || instances == nil || len(instances) > 1 || read("/1.0/operations?all-projects=true&recursion=1", &operations) != nil || operations == nil || len(operations) > 16 {
		return zero, ErrNative
	}
	out := dirinventory.Generation{Allocation: a, State: "allocated", Instances: []dirinventory.Instance{}, Operations: []dirinventory.Operation{}}
	for _, i := range instances {
		id := i.Config["volatile.uuid"]
		if !name(i.Name) || !uuid(id) || i.Type != "container" || i.Project != "" && i.Project != "default" || i.Status != 102 && i.Status != 103 {
			return zero, ErrNative
		}
		out.Instances = append(out.Instances, dirinventory.Instance{Name: i.Name, ResourceID: id, Running: i.Status == 103})
	}
	for _, ops := range operations {
		for _, op := range ops {
			if !uuid(op.ID) || op.Project != "" && op.Project != "default" || len(out.Operations) >= 128 {
				return zero, ErrNative
			}
			affected := []string{}
			for kind, resources := range op.Resources {
				for _, path := range resources {
					if kind != "instances" && kind != "containers" {
						return zero, ErrNative
					}
					n := strings.TrimPrefix(path, "/1.0/"+kind+"/")
					if n == path || !name(n) {
						return zero, ErrNative
					}
					if !slices.Contains(affected, n) {
						affected = append(affected, n)
					}
				}
			}
			out.Operations = append(out.Operations, dirinventory.Operation{ID: op.ID, Status: op.Status, Instances: affected})
		}
	}
	if !verify() || !live() {
		return zero, ErrNative
	}
	slices.SortFunc(out.Operations, func(a, b dirinventory.Operation) int { return strings.Compare(a.ID, b.ID) })
	return out, nil
}
