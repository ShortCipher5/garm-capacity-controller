//go:build linux && garm_stock_provider_wire_qualification

package admission

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	common "github.com/cloudbase/garm-provider-common/params"
)

const stockWireQualificationPin = "fdb779af3b7e467cb71c6a77be2187e41bdfcef8"

//go:embed testdata/stock_wire_v022.gotmpl
var stockWireUpstreamTest []byte

type stockWireCommand struct {
	Command, Controller, Pool, Name, Instance string
}

// This test-only provider executable is invoked by the real pinned upstream
// external provider. It has no native operation or installed credentials.
func TestStockWireProviderChild(t *testing.T) {
	if os.Getenv("GCC_STOCK_WIRE_CHILD") != "1" {
		return
	}
	cmd := stockWireCommand{Command: os.Getenv("GARM_COMMAND"), Controller: os.Getenv("GARM_CONTROLLER_ID"),
		Pool: os.Getenv("GARM_POOL_ID"), Instance: os.Getenv("GARM_INSTANCE_ID")}
	if os.Getenv("GARM_INTERFACE_VERSION") != "v0.1.1" || cmd.Controller == "" || cmd.Pool == "" {
		os.Exit(2)
	}
	switch cmd.Command {
	case "CreateInstance":
		raw, err := io.ReadAll(io.LimitReader(os.Stdin, (64<<10)+1))
		var boot common.BootstrapInstance
		if err != nil || len(raw) > 64<<10 || json.Unmarshal(raw, &boot) != nil ||
			boot.PoolID != cmd.Pool || boot.Name == "" || !boot.JitConfigEnabled || cmd.Instance != "" {
			os.Exit(2)
		}
		cmd.Name = boot.Name // Never forward other bootstrap fields.
	case "StartInstance", "DeleteInstance":
		if cmd.Instance == "" {
			os.Exit(2)
		}
	default:
		os.Exit(2)
	}
	path := os.Getenv("GARM_PROVIDER_CONFIG_FILE")
	if !filepath.IsAbs(path) {
		os.Exit(2)
	}
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		os.Exit(2)
	}
	u := c.(*net.UnixConn)
	if u.SetDeadline(time.Now().Add(20*time.Second)) != nil || json.NewEncoder(u).Encode(cmd) != nil || u.CloseWrite() != nil {
		os.Exit(2)
	}
	reply, err := io.ReadAll(io.LimitReader(u, 4097))
	_ = u.Close()
	if err != nil || len(reply) > 4096 {
		os.Exit(2)
	}
	if cmd.Command != "CreateInstance" {
		if string(reply) != "held\n" {
			os.Exit(2)
		}
		os.Exit(1) // Never acknowledge a lifecycle mutation.
	}
	if !json.Valid(reply) {
		os.Exit(2)
	}
	if _, err := os.Stdout.Write(reply); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

func stockWireAbsolute(t *testing.T, name string) string {
	t.Helper()
	p := os.Getenv(name)
	resolved, err := filepath.EvalSymlinks(p)
	if err != nil || !filepath.IsAbs(p) || p != resolved {
		t.Fatal("qualification requires a canonical absolute input:", name)
	}
	return p
}

func stockWireWrite(t *testing.T, path string, raw []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path, raw, mode); err != nil {
		t.Fatal("could not create private stock wire fixture")
	}
}

type stockWireDiagnostic struct{ first []byte }

func (d *stockWireDiagnostic) Write(p []byte) (int, error) {
	if n := min(len(p), 4096-len(d.first)); n > 0 {
		d.first = append(d.first, p[:n]...)
	}
	return len(p), nil
}

func runStockWireCommand(c *exec.Cmd) error {
	d := new(stockWireDiagnostic)
	c.Stdout, c.Stderr = d, d
	if err := c.Run(); err != nil {
		return fmt.Errorf("%w: %q", err, d.first)
	}
	return nil
}

func stockWireAccept(t *testing.T, listener *net.UnixListener, done <-chan error) (*net.UnixConn, stockWireCommand) {
	t.Helper()
	end := time.Now().Add(25 * time.Second)
	if listener.SetDeadline(end) != nil {
		t.Fatal("could not bound stock callback")
	}
	c, err := listener.AcceptUnix()
	if err != nil {
		select {
		case actorErr := <-done:
			t.Fatalf("pinned actor exited before the callback: %v", actorErr)
		default:
			t.Fatal("did not observe pinned stock callback")
		}
	}
	t.Cleanup(func() { _ = c.Close() })
	if c.SetDeadline(end) != nil {
		t.Fatal("could not bound stock callback frame")
	}
	raw, err := io.ReadAll(io.LimitReader(c, 4097))
	var got stockWireCommand
	if err != nil || len(raw) > 4096 || json.Unmarshal(raw, &got) != nil || !time.Now().Before(end) {
		t.Fatal("invalid or expired stock callback frame")
	}
	return c, got
}

func TestStock022OpaqueProviderWireRoundTrip(t *testing.T) {
	if os.Getenv("GCC_STOCK_WIRE_QUALIFY") != "1" {
		t.Skip("requires privately prepared exact upstream source, Go 1.27.4 and reviewed offline modules")
	}
	work := stockWireAbsolute(t, "GCC_STOCK_WIRE_SOURCE")
	goTool := stockWireAbsolute(t, "GCC_STOCK_WIRE_GO")
	modules := stockWireAbsolute(t, "GCC_STOCK_WIRE_MODULES")
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Minute)
	defer cancel()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + dir, "TMPDIR=" + dir, "GOCACHE=" + filepath.Join(dir, "cache"),
		"GOENV=off", "GOWORK=off", "GOPROXY=off", "GOSUMDB=off", "GOTOOLCHAIN=local", "GOTELEMETRY=off", "CGO_ENABLED=1", "GOMODCACHE=" + modules,
		"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null", "GIT_OPTIONAL_LOCKS=0"}
	command := func(path string, args ...string) *exec.Cmd {
		c := exec.CommandContext(ctx, path, args...)
		c.Dir, c.Env = work, append([]string(nil), env...)
		return c
	}
	revision, err := command("/usr/bin/git", "-c", "core.fsmonitor=false", "rev-parse", "HEAD").Output()
	if err != nil || strings.TrimSpace(string(revision)) != stockWireQualificationPin {
		t.Fatal("unreviewed GARM source")
	}
	dirty, err := command("/usr/bin/git", "-c", "core.fsmonitor=false", "status", "--porcelain", "--untracked-files=all", "--ignored").Output()
	if err != nil || len(dirty) != 0 {
		t.Fatal("GARM source is not the untouched pin")
	}
	tracked, err := command("/usr/bin/git", "ls-files", "-v", "-z").Output()
	if err != nil || len(tracked) == 0 || len(tracked) > 1<<20 || tracked[len(tracked)-1] != 0 {
		t.Fatal("cannot establish the pinned source index")
	}
	for _, line := range bytes.Split(tracked[:len(tracked)-1], []byte{0}) {
		if !bytes.HasPrefix(line, []byte("H ")) {
			t.Fatal("source index conceals a tracked file")
		}
	}
	version, err := command(goTool, "version").Output()
	if err != nil || string(bytes.TrimSpace(version)) != "go version go1.27.4 linux/amd64" {
		t.Fatal("stock qualification requires reviewed Go 1.27.4 linux/amd64")
	}
	src := filepath.Join(dir, "stock_wire_overlay_test.go")
	stockWireWrite(t, src, stockWireUpstreamTest, 0600)
	over, err := json.Marshal(map[string]any{"Replace": map[string]string{
		filepath.Join(work, "runner/providers/v0.1.1/capacity_stock_wire_qualification_test.go"): src,
	}})
	if err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	stockWireWrite(t, overlay, over, 0600)
	actor := filepath.Join(dir, "upstream-provider-test")
	if err := runStockWireCommand(command(goTool, "test", "-p", "2", "-tags=testing", "-mod=readonly", "-overlay", overlay, "-c", "-o", actor, "./runner/providers/v0.1.1")); err != nil {
		t.Fatal("pinned offline GARM build failed:", err)
	}

	testExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	provider := filepath.Join(dir, "provider")
	quoted := "'" + strings.ReplaceAll(testExe, "'", "'\\''") + "'"
	stockWireWrite(t, provider, []byte("#!/bin/sh\nGCC_STOCK_WIRE_CHILD=1 exec "+quoted+" -test.run '^TestStockWireProviderChild$'\n"), 0700)
	socket := filepath.Join(dir, "p.sock")
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	if err != nil {
		t.Fatal("private fixture socket unavailable")
	}
	defer listener.Close()
	if err := os.Chmod(socket, 0600); err != nil {
		t.Fatal("could not restrict fixture socket")
	}
	run := func(mode string, authority StockProviderAuthority, name string) <-chan error {
		done := make(chan error, 1)
		c := command(actor, "-test.run", "^TestCapacityStockOpaqueWireCrossProcess$", "-test.timeout", "80s")
		c.Env = append(c.Env, "GCC_SW_MODE="+mode, "GCC_SW_SOCKET="+socket, "GCC_SW_PROVIDER="+provider,
			"GCC_SW_DB="+filepath.Join(dir, "garm.db"), "GCC_SW_POOL="+authority.PoolID, "GCC_SW_CONTROLLER="+authority.Controller,
			"GCC_SW_PROVIDER_NAME="+authority.ProviderName, "GCC_SW_NAME="+name,
			"GCC_SW_ROW=33333333-3333-4333-8333-333333333333", "GCC_SW_REPO="+profileRepo)
		go func() { done <- runStockWireCommand(c) }()
		return done
	}

	nativeJobAuthenticBindingTerminalReplayAndChargeRetention(t, nil, nativeJobRetirementFollowUp{
		dispatchOriginalOnly: func(t *testing.T, s *SQLiteStore, plan ExecutionPlan, host HostBinding,
			authority StockProviderAuthority, execute func(context.Context, DispatchPermit) (DispatchReceipt, error)) {
			if err := s.PrepareOfflineStockCreateHandleJournal(ctx); err != nil {
				t.Fatal(err)
			}
			name := plan.Execution.Name
			first := run("create", authority, name)
			conn, got := stockWireAccept(t, listener, first)
			if got != (stockWireCommand{Command: "CreateInstance", Controller: authority.Controller, Pool: authority.PoolID, Name: name}) {
				t.Fatal("upstream CREATE did not carry the exact fixture context")
			}
			created, err := s.ExecuteOfflineProtectedStockDispatch(ctx, plan, host, authority, stockDigest(), execute)
			if err != nil || created.Authority != authority || created.RequestKey != plan.Request.Key || created.NativeName != name ||
				created.StockInstanceID != "33333333-3333-4333-8333-333333333333" || created.Handle.String() == "" {
				t.Fatal("R2 did not commit the exact original handle", err)
			}
			if err := json.NewEncoder(conn).Encode(common.ProviderInstance{Name: name, ProviderID: created.Handle.String(),
				OSType: common.Linux, OSArch: common.Amd64, Status: common.InstanceRunning}); err != nil {
				t.Fatal("could not return committed first result")
			}
			_ = conn.Close()
			if err := <-first; err != nil {
				t.Fatal("pinned upstream CREATE/persist process failed:", err)
			}

			reopen := run("held", authority, name)
			for _, want := range []struct{ command, id string }{
				{"StartInstance", created.Handle.String()},
				{"DeleteInstance", created.Handle.String()},
				{"DeleteInstance", name}, // The negative name cleanup is held too.
			} {
				conn, got := stockWireAccept(t, listener, reopen)
				if got != (stockWireCommand{Command: want.command, Controller: authority.Controller, Pool: authority.PoolID, Instance: want.id}) {
					t.Fatal("pinned callback lost exact original scope or identifier")
				}
				if _, err := io.WriteString(conn, "held\n"); err != nil {
					t.Fatal("could not preserve held result")
				}
				_ = conn.Close()
			}
			if err := <-reopen; err != nil {
				t.Fatal("pinned upstream reopen/held process failed:", err)
			}
			if rec, err := s.LookupStockCreateHandle(ctx, authority, created.Handle); err != nil || rec != created {
				t.Fatal("held callbacks changed the exact original history")
			}
			if sqliteSnapshot(t, s).Allocated.Global.Runners != 1 {
				t.Fatal("held callbacks changed the retained charge")
			}
		},
	})
}
