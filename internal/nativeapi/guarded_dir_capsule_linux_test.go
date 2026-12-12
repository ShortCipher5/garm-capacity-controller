//go:build linux

package nativeapi

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

func TestCapsuleShutdownLostAckKeepsTheOriginalPidfd(t *testing.T) {
	h := func(x string) string { return strings.Repeat(x, 64) }
	var root map[string]any
	if err := json.Unmarshal(rootFixture(t), &root); err != nil {
		t.Fatal(err)
	}
	m := root["metadata"].(map[string]any)
	m["auth_user_method"], m["config"] = "unix", map[string]string{}
	env := m["environment"].(map[string]any)
	env["server_version"], env["addresses"] = GuardedDirNativeVersion, []string{}
	rootBytes, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	path := t.TempDir()
	if err := os.Chmod(path, 0700); err != nil {
		t.Fatal(err)
	}
	journal, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	key, signer, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	head := writeranchor.Head{Epoch: 6, CheckpointSHA256: h("5")}
	identity, err := parsePinnedIncusIdentity(rootBytes, h("a"), time.Now(), GuardedDirNativeVersion, "7.0.1", "default")
	if err != nil {
		t.Fatal(err)
	}
	allocation := nativeidentity.DirAllocation{
		Version: nativeidentity.DirStagedAllocationVersion, StorageBackend: nativeidentity.DirStorageBackend, StorageLayout: nativeidentity.DirCapsuleLayout,
		ID: h("b"), RequestKey: h("b"), Controller: "fixture", Host: "fixture", DomainID: identity.DomainID(), PolicyDigest: h("c"),
		RepositoryID: "11111111-1111-4111-8111-111111111111", GARMPoolID: "22222222-2222-4222-8222-222222222222",
		GroupID: "33333333-3333-4333-8333-333333333333", NativeProject: "default", NativePool: "guarded",
		NativeServerKey: identity.ServerKey(), NativeOrigin: identity.Origin(), NativeScope: identity.Scope(),
		OwnerIncarnation: h("d"), OwnerScopeSHA256: h("e"), BootID: "44444444-4444-4444-8444-444444444444",
		KernelRelease: "6.12.0", MountNamespaceInode: 5,
		BackingDirectory: nativeidentity.DirMount{MountID: 10, Inode: 2, DeviceMajor: 8},
		BackingFile:      nativeidentity.DirMount{MountID: 10, Inode: 3, DeviceMajor: 8},
		SourceDirectory:  nativeidentity.DirMount{MountID: 11, Inode: 2, DeviceMajor: 7, DeviceMinor: 4},
		LoopIndex:        4, DiskSequence: 30, FilesystemUUID: "55555555-5555-4555-8555-555555555555", AllocatedBytes: 1 << 20,
	}
	pre := nativeidentity.DirPreStart{Allocation: allocation, NativeName: "original", Root: allocation.SourceDirectory,
		ParentClaim: h("1"), CreateClaim: h("2"), CreateOperation: "66666666-6666-4666-8666-666666666666",
		ResourceID: "77777777-7777-4777-8777-777777777777"}
	pre.Root.Inode++
	original := nativeidentity.DirIncarnation{PreStart: pre, StartClaim: h("3"), StartOperation: "88888888-8888-4888-8888-888888888888",
		RootGeneration: "99999999-9999-4999-8999-999999999999", PIDNamespaceInode: 32, CgroupInode: 37}
	terminal := DirProcessTerminal{original: original, claim: h("4"), operation: "11111111-2222-4333-8444-555555555555", at: time.Now().UTC()}
	if !terminal.original.Valid() {
		t.Fatal("invalid fixture original")
	}

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	daemon := exec.CommandContext(ctx, "/bin/sleep", "10")
	if err := daemon.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		_ = daemon.Wait()
		close(done)
	}()
	defer func() {
		cancel()
		<-done
	}()
	pidfd, err := unix.PidfdOpen(daemon.Process.Pid, 0)
	if err != nil {
		t.Fatal(err)
	}

	intent, dispatches := 0, 0
	replacementVisible := true
	transport := dirPoolBirthTransport(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodPut && r.URL.RequestURI() == "/internal/shutdown?force=false" {
			dispatches++
			if intent != 1 || dispatches != 1 {
				t.Fatal("shutdown did not use exactly one prior intent")
			}
			if _, err := readCapsuleExit(journal, allocation, key, uint32(os.Geteuid())); err == nil {
				t.Fatal("shutdown intent was accepted before positive pidfd readback")
			}
			if err := daemon.Process.Kill(); err != nil {
				t.Fatal(err)
			}
			return nil, errors.New("fixture lost the stock shutdown acknowledgement")
		}
		raw := rootBytes
		switch r.URL.Path {
		case "/1.0/storage-pools/guarded":
			raw = []byte(`{"type":"sync","status_code":200,"metadata":{"name":"guarded","driver":"dir","status":"Created","config":{"source":"/var/lib/garm-dir-capsule/pool"}}}`)
		case "/1.0/instances":
			raw = []byte(`{"type":"sync","status_code":200,"metadata":[]}`)
			if replacementVisible {
				raw = []byte(`{"type":"sync","status_code":200,"metadata":["/1.0/instances/original"]}`)
			}
		case "/1.0":
		default:
			t.Fatalf("unexpected native read %s", r.URL.Path)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(raw))}, nil
	})
	client := &GuardedDirClient{pidfd: pidfd, capsuleJournal: journal, daemon: GuardedDirDaemon{Allocation: allocation, LXCVersion: "7.0.1",
		PoolSource: nativeidentity.DirCapsulePoolSource, OwnerBoundary: func(context.Context) error { return nil }},
		transport: &Client{http: &http.Client{Transport: transport}}, capsuleShutdown: func(commitment string) error {
			intent++
			if commitment != terminal.retained().TerminalRecord() {
				t.Fatal("shutdown intent lost its original terminal record")
			}
			return writeCapsuleRecord(journal, "shutdown", []byte(commitment+"\n"))
		}}
	t.Cleanup(client.Close)
	if err := client.WithdrawCapsuleExport(ctx, terminal, head, signer); err == nil || intent != 0 || dispatches != 0 {
		t.Fatal("a same-name replacement allowed the daemon shutdown")
	}
	if _, err := readCapsuleExit(journal, allocation, key, uint32(os.Geteuid())); err == nil {
		t.Fatal("live capsule had retained exit proof")
	}
	replacementVisible = false
	for range 2 {
		if err := client.WithdrawCapsuleExport(ctx, terminal, head, signer); err != nil {
			t.Fatalf("original pidfd readback failed: %v", err)
		}
	}
	if intent != 1 || dispatches != 1 {
		t.Fatalf("original shutdown repeated: intents=%d dispatches=%d", intent, dispatches)
	}
	client.Close()
	journal.Close()
	journal, err = os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer journal.Close()
	exit, err := readCapsuleExit(journal, allocation, key, uint32(os.Geteuid()))
	if err != nil || exit.KeeperHead() != head {
		t.Fatalf("reopen retained exit and keeper head: %v", err)
	}
	retained, err := terminal.Retain(signer)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(retained)
	if err != nil {
		t.Fatal(err)
	}
	record := retained.Statement.TerminalRecord()
	if _, err := exit.ReconnectRetainedCapsuleTerminal(ctx, original, terminal.claim, terminal.operation, record, raw, key); err != nil {
		t.Fatalf("original writer-retained delete did not reconnect: %v", err)
	}
	if _, err := exit.ReconnectRetainedCapsuleTerminal(ctx, original, terminal.claim, terminal.operation, h("7"), raw, key); err == nil {
		t.Fatal("mismatched writer-retained terminal reconnected")
	}
	replacement := allocation
	replacement.DiskSequence++
	if _, err := readCapsuleExit(journal, replacement, key, uint32(os.Geteuid())); err == nil {
		t.Fatal("same journal accepted with a different storage generation")
	}
}
