//go:build linux

package nativezfs

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
)

func TestHostedModernArtifactPrimitives(t *testing.T) {
	if os.Getenv("GCC_HOSTED_MODERN_ZFS") != "true" {
		t.Skip("requires disposable modern OpenZFS fixture")
	}
	dir, pool := os.Getenv("GCC_MODERN_ZFS_ARTIFACTS"), os.Getenv("GCC_MODERN_ZFS_POOL")
	if os.Geteuid() != 0 || !regexp.MustCompile(`^/var/lib/gcc-zfs-artifact\.[A-Za-z0-9]{8}$`).MatchString(dir) ||
		!regexp.MustCompile(`^gccartifact-[a-z0-9]{8}$`).MatchString(pool) {
		t.Fatal("invalid disposable ZFS fixture")
	}
	tree := pool + "/test-parent"
	digest := func(path string) string {
		t.Helper()
		f, e := os.Open(path)
		if e != nil {
			t.Fatal(e)
		}
		defer f.Close()
		h := sha256.New()
		if _, e := io.Copy(h, f); e != nil {
			t.Fatal(e)
		}
		return fmt.Sprintf("%x", h.Sum(nil))
	}
	zfs, zpool := filepath.Join(dir, "zfs"), filepath.Join(dir, "zpool")
	zfsHelp, quotaHelp := filepath.Join(dir, "zfs-exec"), filepath.Join(dir, "quota-read")
	cfg := ArtifactConfiguration{Binary: zfs, BinarySHA256: digest(zfs), Helper: zfsHelp, HelperSHA256: digest(zfsHelp),
		ParentDataset: tree, QuotaBytes: 128 << 20, Image: filepath.Join(dir, "runtime.raw")}
	cfg.ImageSHA256 = digest(cfg.Image)
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()
	binary, e := openBinary(cfg.Binary, cfg.BinarySHA256)
	if e != nil {
		t.Fatal("open pinned ZFS binary", e)
	}
	defer binary.Close()
	helper, e := openBinary(cfg.Helper, cfg.HelperSHA256)
	if e != nil {
		t.Fatal("open pinned ZFS helper", e)
	}
	defer helper.Close()
	ns, e := os.Open("/proc/self/ns/user")
	if e != nil {
		t.Fatal(e)
	}
	defer ns.Close()
	cmd := systemCommands{binary, helper}
	version, e := cmd.run(ctx, []string{"version"}, ns)
	const candidate = "zfs-2.2.2-0ubuntu9.5\nzfs-kmod-2.4.1-1ubuntu5.1\n"
	if e != nil || string(version) != candidate || supportedVersion(version) {
		t.Fatalf("wrong userspace/kernel experiment tuple or unexpectedly qualified: %q (%v)", version, e)
	}
	t.Log("Exact experimental tuple read through real pinned native ZFS helper")
	parent, e := read(ctx, cmd, tree, ns)
	if e != nil || !number(parent["guid"]) || parent["type"] != "filesystem" || parent["zoned"] != "off" {
		t.Fatal("read disposable parent filesystem", e)
	}
	cfg.ParentGUID = parent["guid"]
	pools, e := nativequota.NewPoolReader(nativequota.Configuration{Binary: zpool, BinarySHA256: digest(zpool), Helper: quotaHelp, HelperSHA256: digest(quotaHelp)})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = CreateHostArtifactRoot(ctx, cfg, pools); !errors.Is(e, ErrRefused) {
		t.Fatal("production creation should refuse the unqualified pair", e)
	}
	entries, e := os.ReadDir(ArtifactRegistry)
	if e != nil || len(entries) != 0 {
		t.Fatal("production gate refusal must leave birth journal untouched", e)
	}
	if _, e := os.Lstat(ArtifactMount); !os.IsNotExist(e) {
		t.Fatal("production gate refusal unexpectedly created the artifact mount")
	}
	t.Log("Actual production birth function refused before durable effects")

	account, e := pools.Read(ctx, pool)
	if e != nil {
		t.Fatal("read real pool accounting using current parser", e)
	}
	const id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	r := artifactRecord{Version: 1, ID: id, Dataset: tree + "/control-" + id, ParentDataset: tree, ParentGUID: cfg.ParentGUID,
		Pool: pool, PoolGUID: account.GUID(), PoolLoadGUID: account.LoadGUID(), QuotaBytes: cfg.QuotaBytes, ImageSHA256: cfg.ImageSHA256}
	// An experiment-only dataset; never calls protected birth with an override.
	if _, e = cmd.run(ctx, []string{"create", "-u", "-o", "quota=134217728", "-o", "mountpoint=legacy", "-o", "canmount=noauto", "-o", "zoned=off", r.Dataset}, ns); e != nil {
		t.Fatal("native helper failed to create bounded disposable filesystem", e)
	}
	props, e := read(ctx, cmd, r.Dataset, ns)
	r.GUID = props["guid"]
	if e != nil || !number(r.GUID) || r.GUID == cfg.ParentGUID || !artifactProperties(props, r) {
		t.Fatal("actual bounded filesystem properties differ", e)
	}
	state, size, e := mountArtifact(ctx, cfg, r)
	if e != nil {
		t.Fatal("legacy artifact mount and pinned image copy", e)
	}
	r.ImageBytes = size
	b := HostArtifactRoot{cfg, r, state, pools}
	defer b.Close()
	o, e := b.Observe(ctx)
	if e != nil || !o.Fresh() || o.RootGUID() != r.GUID || o.QuotaBytes() != cfg.QuotaBytes {
		t.Fatal("production readback rejected actual modern filesystem", e)
	}
	paths, e := b.Paths(ctx)
	if e != nil {
		t.Fatal(e)
	}
	bytes, e := os.ReadFile(paths.Image)
	if e != nil || strings.TrimSpace(string(bytes)) != "synthetic diagnostic image" {
		t.Fatal("mounted artifact bytes did not match fixture")
	}
	t.Log("Modern host artifact quota, GUID, mount flags, image custody and live recheck matched; production gate unchanged")
}
