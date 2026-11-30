package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"golang.org/x/crypto/ssh"
)

func TestReviewedOrdinaryInventoryArtifactRunsFixedHeadroom(t *testing.T) {
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Skip("ordinary installer supports static amd64 and arm64 artifacts")
	}
	key := func() ssh.PublicKey {
		pub, _, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		k, err := ssh.NewPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	ctx, cancel := context.WithTimeout(t.Context(), 45*time.Second)
	defer cancel()
	// This is the bootstrapper's real reviewed, static artifact, paired with
	// the existing authorized-key line; no SSH daemon or host is changed.
	const installedPath = "/usr/local/libexec/capacity-host-inventory"
	artifact := filepath.Join(t.TempDir(), strings.TrimPrefix(installedPath, "/"))
	if err := os.MkdirAll(filepath.Dir(artifact), 0700); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, "go", "build", "-trimpath", "-buildvcs=false", "-o", artifact, ".")
	cmd.Env = append(cmd.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build installer artifact: %v (%s)", err, out)
	}
	data, err := os.ReadFile(artifact)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(data)
	plan := hostbootstrap.Plan{
		Address: "192.0.2.20", Port: 22, AdminUser: "fixture-admin", ControllerIP: "192.0.2.10", Architecture: runtime.GOARCH,
		HostKey: string(ssh.MarshalAuthorizedKey(key())), InventoryKey: string(ssh.MarshalAuthorizedKey(key())),
		AdminKeyFingerprint: ssh.FingerprintSHA256(key()), ArtifactSHA256: hex.EncodeToString(h[:]),
	}
	req := hostbootstrap.Request{Plan: plan, ReviewDigest: hostbootstrap.Digest(plan), Artifact: data}
	if err := hostbootstrap.Validate(req); err != nil {
		t.Fatalf("installer rejected the artifact: %v", err)
	}
	raw, err := hostbootstrap.AuthorizedKey(plan)
	if err != nil {
		t.Fatal(err)
	}
	_, _, opts, rest, err := ssh.ParseAuthorizedKey(raw)
	if err != nil || len(rest) != 0 || len(opts) != 3 || opts[0] != "restrict" || opts[1] != "from=\""+plan.ControllerIP+"\"" ||
		opts[2] != "command=\""+installedPath+"\"" {
		t.Fatalf("installed path and forced command disagree: %v %v", opts, err)
	}

	runForced := func(original, stdin string, args ...string) ([]byte, error) {
		c := exec.CommandContext(ctx, artifact, args...)
		c.Env = []string{"SSH_ORIGINAL_COMMAND=" + original}
		c.Stdin = strings.NewReader(stdin)
		return c.Output()
	}
	b, err := runForced(hostinventory.HeadroomCommand, "")
	if err != nil || !bytes.HasPrefix(b, []byte(hostinventory.HeadroomCommand+"\n")) || bytes.Count(b, []byte("\n")) != 10 ||
		!bytes.Contains(b, []byte("\ngarm_inventory_v1\n")) {
		t.Fatalf("forced binary did not return the bounded headroom protocol: %v (%q)", err, b)
	}
	// An enrolled observer uses the same installed helper with the boot-bound
	// probe. Require the actual OS boot ID; a merely well-shaped ID is not enough.
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		t.Fatal(err)
	}
	bound, err := runForced(hostinventory.BoundHeadroomCommand, "")
	header := hostinventory.BoundHeadroomCommand + "\n" + strings.TrimSpace(string(boot)) + "\n" + hostinventory.HeadroomCommand + "\n"
	if err != nil || !bytes.HasPrefix(bound, []byte(header)) || bytes.Count(bound, []byte("\n")) != 12 ||
		!bytes.Contains(bound, []byte("\ngarm_inventory_v1\n")) {
		t.Fatalf("forced binary did not return the boot-bound protocol: %v", err)
	}
	for _, tc := range []struct {
		original, input string
		args            []string
	}{
		{hostinventory.HeadroomCommand + " /other", "", nil},
		{hostinventory.HeadroomCommand, "x", nil},
		{hostinventory.HeadroomCommand, "", []string{"--pool"}},
		{hostinventory.BoundHeadroomCommand + " /other", "", nil},
		{hostinventory.BoundHeadroomCommand, "x", nil},
		{hostinventory.BoundHeadroomCommand, "", []string{"--pool"}},
		{"/bin/sh -s;id", "", nil},
	} {
		if out, err := runForced(tc.original, tc.input, tc.args...); err == nil || len(out) != 0 {
			t.Fatalf("input unexpectedly reached the inventory protocol: %v", tc)
		}
	}
}
