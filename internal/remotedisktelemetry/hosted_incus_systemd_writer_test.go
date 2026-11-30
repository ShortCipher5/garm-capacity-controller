//go:build linux

package remotedisktelemetry

import (
	"context"
	"encoding/hex"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Called only inside the tightly scoped, real GitHub-hosted native fixture.
// The MainPID was obtained beforehand from systemd (not Incus API JSON).
func testHostedPackagedIncusWriter(t *testing.T, ctx context.Context, review localReview, dir *os.File, daemonRoot, source string) {
	t.Helper()
	if os.Geteuid() != 0 || os.Getenv("GCC_HOSTED_INCUS_DAEMON_MODE") != "packaged" ||
		os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
		t.Fatal("packaged writer qualification requires its actual disposable host case")
	}
	mainPID, err := strconv.ParseInt(os.Getenv("GCC_HOSTED_INCUS_DAEMON_PID"), 10, 32)
	digest, decodeErr := hex.DecodeString(os.Getenv("GCC_HOSTED_INCUS_DAEMON_SHA"))
	if err != nil || mainPID <= 1 || decodeErr != nil || len(digest) != 32 {
		t.Fatal("missing independently selected systemd MainPID or executable digest")
	}
	var hash [32]byte
	copy(hash[:], digest)
	if unexpected, err := pinLocalIncusDaemon(ctx, daemonRoot, hash); unexpected != nil || err == nil {
		if unexpected != nil {
			unexpected.close()
		}
		t.Fatal("fixture listener is not independently socket-activated")
	}
	d, err := pinPackagedIncusDaemon(ctx, daemonRoot, int32(mainPID), hash)
	if err != nil {
		t.Fatalf("independently selected packaged process identity did not qualify: %v", err)
	}
	defer d.close()
	subject := incusRouteSubject{
		project: os.Getenv("GCC_HOSTED_INCUS_PROJECT"), instance: os.Getenv("GCC_HOSTED_INCUS_GUEST"),
		controller: os.Getenv("GCC_HOSTED_INCUS_CONTROLLER"), garmPool: os.Getenv("GCC_HOSTED_INCUS_GARM_POOL"),
	}
	pool := review.scope.StoragePool
	if !subject.valid() || subject.project != strings.Replace(pool, "-pool-", "-project-", 1) ||
		subject.instance != strings.Replace(pool, "-pool-", "-guest-", 1) {
		t.Fatal("incorrect disposable instance scope")
	}
	if actual, ok := d.liveDirRoute(ctx, subject, pool); !ok || actual != source {
		t.Fatal("the actual systemd-activated Incus HTTP writer did not prove its exact route across fresh sockets")
	}
	custody, ok := bindLocalIncusDirectory(ctx, d, subject, review, daemonRoot, dir)
	if !ok || !custody.current(ctx) {
		t.Fatal("failed to bind packaged response writer to its real ext4 directory")
	}
	check := hostedIncusSenderRoundTrip(t, ctx, review, dir, custody)
	check(true)
	d.close() // local owner withdrawal only; don't restart the fixture daemon
	check(false)
	t.Log("packaged PID1 listener supplied no writer authority; exact per-fragment Incus writer and root lease qualified")
}
