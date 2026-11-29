package remotedisktelemetry

import (
	"context"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestIncusCustodyRequiresExactVersionStandaloneAndEffectiveRoot(t *testing.T) {
	root := `{"api_version":"1.0","auth":"trusted","environment":{"server_version":"7.0.2","server_clustered":false}}`
	if !incusCustodyRoot([]byte(root)) {
		t.Fatal("exact API not accepted")
	}
	for _, alternative := range []string{
		strings.Replace(root, "7.0.2", "7.0.3", 1),
		strings.Replace(root, "false", "true", 1),
		strings.Replace(root, "false", "null", 1),
		strings.Replace(root, `"auth"`, `"Auth"`, 1),
	} {
		if incusCustodyRoot([]byte(alternative)) {
			t.Fatal("unsupported daemon accepted")
		}
	}
	s := incusRouteSubject{"fixture-project", "fixture-runner", "11111111-1111-4111-8111-111111111111", "22222222-2222-4222-8222-222222222222", nil}
	params := `{"user.runner-controller-id":"` + s.controller + `","user.runner-pool-id":"` + s.garmPool + `"}`
	instance := `{"name":"fixture-runner","project":"fixture-project","type":"container","config":` + params +
		`,"expanded_config":` + params + `,"devices":{"old":{"path":"/","type":"disk","pool":"ignored-local-draft"}},"expanded_devices":` +
		`{"boot":{"path":"/","type":"disk","pool":"runner-data"},"cache":{"path":"/cache","type":"disk","pool":"other"}}}`
	if !incusCustodyInstance([]byte(instance), s, "runner-data") {
		t.Fatal("exact effective route not accepted")
	}
	for _, alternative := range []string{
		strings.Replace(instance, s.controller, s.garmPool, 1),
		strings.Replace(instance, "fixture-project", "another", 1),
		strings.Replace(instance, "container", "virtual-machine", 1),
		strings.Replace(instance, "runner-data", "changed", 1),
		strings.Replace(instance, `"pool":"runner-data"`, `"pool":"runner-data","source":"/wrong"`, 1),
		strings.Replace(instance, `"path":"/cache"`, `"path":"/"`, 1),
		strings.Replace(instance, `"path":"/cache"`, `"path":"//./"`, 1),
		strings.Replace(instance, `"pool":"runner-data"`, `"pool":"runner-data","Pool":"changed"`, 1),
	} {
		if incusCustodyInstance([]byte(alternative), s, "runner-data") {
			t.Fatal("foreign, changed, or ambiguous effective route accepted")
		}
	}
}

func TestIncusCustodyRequiresCurrentDirAndExactSource(t *testing.T) {
	pool := `{"name":"runner-data","status":"Created","driver":"dir","config":{"source":"/fixture/pool","unrelated":"non-projected"}}`
	if got, ok := incusCustodyPoolSource([]byte(pool), "runner-data"); !ok || got != "/fixture/pool" {
		t.Fatal("exact live source not projected")
	}
	for _, alternative := range []string{
		`{"name":"runner-data","status":"Created","driver":"dir"}`,
		strings.Replace(pool, "Created", "Pending", 1),
		strings.Replace(pool, "Created", "Unavailable", 1),
		strings.Replace(pool, `"dir"`, `"zfs"`, 1),
		strings.Replace(pool, "/fixture/pool", "relative", 1),
		strings.Replace(pool, "/fixture/pool", "/fixture/./pool", 1),
		strings.Replace(pool, "/fixture/pool", "/", 1),
		strings.Replace(pool, `"source":"/fixture/pool"`, `"source":"/fixture/pool","Source":"/other"`, 1),
		strings.Replace(pool, `"source":"/fixture/pool"`, `"source":"/fixture/pool","source":"/other"`, 1),
	} {
		if got, ok := incusCustodyPoolSource([]byte(alternative), "runner-data"); ok || got != "" {
			t.Fatal("masked, changed, or ambiguous source accepted")
		}
	}
}

func TestIncusCustodyRefusesDirectorySymlinksAndClosedFD(t *testing.T) {
	work := t.TempDir()
	real := filepath.Join(work, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(work, "alias")
	if err := os.Symlink(real, alias); err != nil {
		t.Fatal(err)
	}
	if dir, ok := openIncusDirectory(real); !ok {
		t.Fatal("real private directory unavailable")
	} else {
		dir.Close()
		if incusExt4Directory(dir, localReview{}) {
			t.Fatal("closed directory accepted")
		}
	}
	for _, candidate := range []string{alias, alias + "/child", real + "/../real", "relative", "/", real + "\n"} {
		if dir, ok := openIncusDirectory(candidate); ok {
			dir.Close()
			t.Fatalf("accepted ambiguous path %q", candidate)
		}
	}
}

func TestIncusCustodyDaemonLifetimeDoesNotSurviveExit(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "read line")
	input, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { input.Close(); _ = cmd.Wait() })
	fd, err := unix.PidfdOpen(cmd.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}
	live := os.NewFile(uintptr(fd), "disposable-process-lifetime")
	defer live.Close()
	if !currentHeldPIDFD(live) {
		t.Fatal("fresh process lifetime not observed")
	}
	_ = input.Close()
	_ = cmd.Wait()
	if currentHeldPIDFD(live) {
		t.Fatal("retired process lifetime still considered current")
	}
}

func TestIncusCustodyMissingPeerAndExpiredLeaseFailClosed(t *testing.T) {
	// Dialing a fixed absent socket is enough to test that an explicit
	// expected state root does not constitute authorization by itself.
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	if d, err := pinLocalIncusDaemon(ctx, t.TempDir(), [32]byte{1}); d != nil || err != ErrLocalDaemonCustody {
		t.Fatal("wrong peer became a reviewed daemon", err)
	}
	expired, stop := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stop()
	if d, err := pinLocalIncusDaemon(expired, "/var/lib/incus", [32]byte{1}); d != nil || err != ErrLocalDaemonCustody {
		t.Fatal("expired lease reached live peer boundary", err)
	}
	dead := (*net.UnixConn)(nil)
	if pid, fd, ok := incusPeerCredentials(dead); pid != 0 || fd != nil || ok {
		t.Fatal("missing socket manufactured peer authority")
	}
}
