//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// TestHostedPrivateOwnerReadContract702 is deliberately test-only. It neither
// constructs a production owner nor calls any lifecycle API. The daemon PID is
// from the fixture's newly created systemd unit; every socket connection is
// independently checked for its root peer before allowing the HTTP read.
func TestHostedPrivateOwnerReadContract702(t *testing.T) {
	if os.Getenv("GCC_OWNER702_TEST") != "true" {
		t.Skip("requires disposable private Incus 7.0.2 fixture")
	}
	path, pool, name, image := os.Getenv("GCC_OWNER702_SOCKET"), os.Getenv("GCC_OWNER702_POOL"),
		os.Getenv("GCC_OWNER702_GUEST"), os.Getenv("GCC_OWNER702_IMAGE")
	pid, err := strconv.ParseInt(os.Getenv("GCC_OWNER702_PID"), 10, 32)
	if err != nil || pid <= 1 || os.Geteuid() != 0 || !hash(image) ||
		!regexp.MustCompile(`^/run/gcc-owner702\.[A-Za-z0-9]{8}/unix\.socket$`).MatchString(path) ||
		filepath.Clean(path) != path || !regexp.MustCompile(`^gcc702-[a-z0-9]{8}$`).MatchString(pool) ||
		name != "gcc-owner-"+pool[len("gcc702-"):] {
		t.Fatal("invalid disposable test fixture")
	}
	dialer := &net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			if network != "tcp" || address != "native.invalid:80" {
				return nil, errors.New("unexpected fixture network destination")
			}
			conn, err := dialer.DialContext(ctx, "unix", path)
			if err != nil {
				return nil, err
			}
			raw, err := conn.(*net.UnixConn).SyscallConn()
			if err != nil {
				conn.Close()
				return nil, err
			}
			var cred *unix.Ucred
			var sockErr error
			err = raw.Control(func(fd uintptr) {
				cred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
			})
			if err != nil || sockErr != nil || cred == nil || cred.Uid != 0 || cred.Pid != int32(pid) {
				conn.Close()
				return nil, errors.New("unexpected private Incus socket peer")
			}
			return conn, nil
		},
	}
	defer transport.CloseIdleConnections()
	client := &Client{http: &http.Client{Transport: transport, Timeout: 8 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	domainID := fmt.Sprintf("%064x", 1)
	identity := func() Identity {
		t.Helper()
		raw, readErr := client.read(ctx, "/1.0")
		if readErr != nil {
			t.Fatal("private native root GET failed", readErr)
		}
		if _, parseErr := parseIdentityDriver(raw, domainID, time.Now(), "7.0.0"); !errors.Is(parseErr, ErrNative) {
			t.Fatal("production identity parser must reject Incus 7.0.2")
		}
		observed, parseErr := decodeIdentityDriver(raw, domainID, time.Now(), "7.0.0")
		if parseErr != nil || observed.ServerVersion() != "7.0.2" || observed.Valid() {
			t.Fatal("unexpected identity schema or usable production identity", parseErr)
		}
		return observed
	}
	first := identity()
	body, err := json.Marshal(map[string]any{
		"config": map[string]string{
			"limits.cpu": "1", "limits.memory": "256MiB", "limits.memory.enforce": "hard",
			"limits.memory.swap": "false", "security.privileged": "false", "security.nesting": "false",
			"security.idmap.isolated": "true", "security.guestapi": "false", "boot.autostart": "false",
			"boot.autorestart": "false",
		},
		"devices": map[string]map[string]string{"root": {
			"type": "disk", "path": "/", "pool": pool, "size": "256MiB",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	prepared := Prepared{name: name, body: string(body), allocation: Allocation{Fingerprint: image},
		pool: Pool{StoragePool: pool, ZFSDataset: pool}}
	resource, err := client.stopped(ctx, prepared)
	if err != nil || !uuid(resource) {
		t.Fatal("native stopped instance reader rejected hosted 7.0.2 readback", err)
	}
	dataset, err := client.dataset(ctx, prepared)
	if err != nil || dataset != pool+"/containers/"+name {
		t.Fatal("native ZFS pool or volume reader rejected hosted 7.0.2 readback", err)
	}
	again, err := client.stopped(ctx, prepared)
	second := identity()
	if err != nil || again != resource || first.ServerKey() != second.ServerKey() ||
		first.ServerName() != second.ServerName() || first.Scope() != second.Scope() {
		t.Fatal("native instance or server identity changed within readback", err)
	}
	t.Log("Production Go native root/instance/pool/volume readers agree on the 7.0.2 read schema; production identity remained invalid")
}
