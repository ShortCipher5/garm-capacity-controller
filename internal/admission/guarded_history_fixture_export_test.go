//go:build linux

package admission

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

// GuardedHistoryFixtureForTest exposes the existing real enrollment fixture to
// the external admission test package, avoiding a production package cycle.
func GuardedHistoryFixtureForTest(t *testing.T) (s *SQLiteStore, path, identity, domain string, scope [sha256.Size]byte) {
	t.Helper()
	path, identity = runtimeFixture(t)
	s, err := OpenRuntimeSQLite(path, identity)
	if err != nil {
		t.Fatal(err)
	}
	f := nativeExecutionFixtureOnStore(t, fixture(time.Now()), s)
	d := f.observation.Record()
	b, err := hex.DecodeString(nativeidentity.Fingerprint([]byte(strings.Join([]string{
		"native-owner-create-dispatch/v1", d.DomainID, d.NativeServerKey, d.NativeOrigin, d.NativeScope, d.PolicyDigest, d.OwnerServerLeaf,
	}, "\x00"))))
	if err != nil || len(b) != len(scope) {
		t.Fatal("invalid scope fixture")
	}
	copy(scope[:], b)
	return s, path, identity, d.DomainID, scope
}
