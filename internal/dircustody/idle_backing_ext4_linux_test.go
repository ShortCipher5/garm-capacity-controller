//go:build linux && disposable_ext4

package dircustody

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// This separate local measurement formats a newly created, exclusive regular
// file in the test directory. Device operations and the host remain fixtures.
func TestDisposableExt4Preparation(t *testing.T) {
	in, id, fx, world := idleFixture(t)
	const tool = "/usr/sbin/mke2fs"
	data, err := os.ReadFile(tool)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(data)
	in.Storage.MKFSPath = tool
	in.Storage.MKFSSHA256 = hex.EncodeToString(pin[:])
	in.Storage.AllocatedBytes = 64 << 20
	var elapsed time.Duration
	count := 0
	fx.createFile = func(ctx context.Context, fd int, name string, size uint64, uuid string, spec AllocateSpec) (int, nativeidentity.DirMount, error) {
		count++
		start := time.Now()
		file, mount, err := createBackingFile(ctx, fd, name, size, uuid, spec)
		elapsed = time.Since(start)
		return file, mount, err
	}
	ctx := t.Context()
	digest, err := runIdle(ctx, in, id, "", idlePrepare, fx)
	if err != nil || !validHash(digest) || count != 1 {
		t.Fatal("format", err, count)
	}
	start := time.Now()
	original, err := transferFixture(t, in, id, digest, fx)
	handoff := time.Since(start)
	if err != nil || original.digest() != digest || count != 1 || world.loopBound || world.mounted || world.dmPresent {
		t.Fatal("transfer", err, count)
	}
	t.Logf("64 MiB regular file allocation, formatting and sync before demand took %s. Handoff took %s with zero further formatter calls.", elapsed, handoff)
}
