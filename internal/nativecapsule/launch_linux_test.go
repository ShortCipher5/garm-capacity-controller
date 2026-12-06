//go:build linux

package nativecapsule

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeboundary"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedevice"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeids"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExplicitNoFallbackNamespaceArguments(t *testing.T) {
	birth := strings.Repeat("a", 64)
	s := launchSpec{runtimeImageRoot, filepath.Join(nativezfs.ArtifactMount, "state", birth, "bootstrap.sock"), birth, 100000000, nativeids.BlockSize}
	a, e := args(s)
	if e != nil {
		t.Fatal(e)
	}
	joined := " " + strings.Join(a, " ") + " "
	for _, required := range []string{" --settings=no ", " --register=no ", " --keep-unit ", " --private-users=100000000:16777216 ", " --private-users-ownership=map ", " --private-network ", " --read-only ", " --directory=" + runtimeImageRoot + " "} {
		if !strings.Contains(joined, required) {
			t.Fatal(required)
		}
	}
	for _, forbidden := range []string{" -U ", " --private-users=pick ", " --network-veth ", " --boot ", " --bind=/ ", " --share-system ", " --image="} {
		if strings.Contains(joined, forbidden) {
			t.Fatal(forbidden)
		}
	}
}
func TestRejectUnsafeConfigBeforeHostEffects(t *testing.T) {
	if _, e := Start(context.Background(), Configuration{}, nativeboundary.Observation{}, nativedevice.Boundary{}); e == nil {
		t.Fatal("zero authority")
	}
	birth := strings.Repeat("a", 64)
	socket := filepath.Join(nativezfs.ArtifactMount, "state", birth, "bootstrap.sock")
	for _, path := range []string{"relative", "/x:host", "/a/../b", "/x\ny", "/alternate-root"} {
		if _, e := args(launchSpec{path, socket, birth, 100000000, nativeids.BlockSize}); e == nil {
			t.Fatal(path)
		}
	}
	if _, e := args(launchSpec{runtimeImageRoot, "/other/bootstrap.sock", birth, 100000000, nativeids.BlockSize}); e == nil {
		t.Fatal("wrong bootstrap mount admitted")
	}
	if os.Geteuid() != 0 && ExecLauncher() == nil {
		t.Fatal("unprivileged helper")
	}
}
