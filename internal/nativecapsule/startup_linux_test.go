//go:build linux

package nativecapsule

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestStartupHostRequiresActualMachineAndBoot(t *testing.T) {
	machine := strings.Repeat("a", 32)
	boot := "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
	hash := sha256.Sum256([]byte(machine))
	pin := hex.EncodeToString(hash[:])
	got, err := matchHostIdentity(machine+"\n", boot+"\n", pin)
	if err != nil || got.MachineSHA256 != pin || got.BootID != boot {
		t.Fatal("valid enrolled machine and boot refused")
	}
	if _, err := matchHostIdentity(strings.Repeat("b", 32), boot, pin); err == nil {
		t.Fatal("different machine admitted")
	}
	if _, err := matchHostIdentity(machine, "unknown", pin); err == nil {
		t.Fatal("unknown boot admitted")
	}
	generation, scope := strings.Repeat("1", 64), strings.Repeat("2", 64)
	r := &Running{confinement: &confinement{startupDigest: pin, owner: startupOwnerRecord{pin, generation, scope}}}
	if !r.MatchesOwner(generation, scope) || r.MatchesOwner(strings.Repeat("3", 64), scope) || r.MatchesOwner(generation, pin) {
		t.Fatal("foreign owner generation or scope accepted")
	}
	r.confinement.failed = true
	if r.MatchesOwner(generation, scope) {
		t.Fatal("failed live boundary retained owner authority")
	}
}
