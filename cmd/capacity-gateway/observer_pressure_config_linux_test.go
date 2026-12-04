//go:build linux

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

func observerPressureFixturePublicKey(n byte) ed25519.PublicKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{n}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
}

func observerPressureFixture(t *testing.T, host, address string, seed byte) observerPressureCohort {
	t.Helper()
	pin := func(offset byte) string {
		return observerPressureDERPin(observerPressureFixturePublicKey(seed + offset))
	}
	hostPublic := observerPressureFixturePublicKey(seed + 1)
	key, err := ssh.NewPublicKey(hostPublic)
	if err != nil {
		t.Fatal(err)
	}
	server, client := pin(1), pin(2)
	return observerPressureCohort{
		host: host,
		monitoring: enrolledmonitoring.OptIn{Enabled: true,
			Enrollment: enrolledmonitoring.Enrollment{
				HostID: host, ReviewID: "review-" + host, ReviewRevision: pin(3),
				ConnectionID: "connection-" + host, ConnectionRevision: 1,
				OriginSHA256: pin(4), ScopeSHA256: pin(5), DaemonSPKISHA256: pin(6), IncusClientSPKISHA256: pin(7),
			},
			Observer: enrolledmonitoring.Observer{
				Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
				ServerSPKISHA256: server, ClientSPKISHA256: client, BootID: "11111111-2222-3333-4444-555555555555",
			},
		},
		transport: sshinventory.PressureOptIn{Enabled: true, Target: sshinventory.Config{
			Address: address, Port: 22, User: sshinventory.PressureUser,
			HostKey: string(ssh.MarshalAuthorizedKey(key)), CredentialRef: "pressure-" + host,
		}, Pins: sshinventory.RolePins{ServerSPKISHA256: server, ClientSPKISHA256: client}},
		enrollmentReviewer: observerPressureFixturePublicKey(240),
		observerReviewer:   observerPressureFixturePublicKey(241),
	}
}

func TestObserverPressureConfigFreezesExactCohortsAndRoleKeys(t *testing.T) {
	a := observerPressureFixture(t, "east", "192.0.2.10", 10)
	b := observerPressureFixture(t, "west", "2001:db8::1", 20)
	in := []observerPressureCohort{b, a}
	// The separately authorized Incus identity may be known to the
	// deployment already. This must not let pressure reuse its key.
	out, err := freezeObserverPressureCohorts(in, []string{a.monitoring.Enrollment.DaemonSPKISHA256}, []string{"legacy-inventory"})
	if err != nil || len(out) != 2 || out[0].host != "east" || out[1].host != "west" {
		t.Fatalf("valid reviewed inventory was refused: %v", err)
	}
	// Both hosts use the same distinct per-role reviewers, but the frozen
	// data cannot be rebound by mutating the supplied config after preflight.
	in[1].host = "replacement"
	a.enrollmentReviewer[0] ^= 0xff
	b.observerReviewer[0] ^= 0xff
	if out[0].host != "east" || bytes.Equal(a.enrollmentReviewer, out[0].enrollmentReviewer) ||
		bytes.Equal(b.observerReviewer, out[1].observerReviewer) {
		t.Fatal("caller retains mutable ownership of frozen pressure config")
	}
	if empty, err := freezeObserverPressureCohorts(nil, nil, nil); err != nil || len(empty) != 0 {
		t.Fatal("default empty deployment did not remain dormant")
	}
}

func TestObserverPressureConfigRejectsUnboundOrUnreviewedTargetShape(t *testing.T) {
	for name, change := range map[string]func(*observerPressureCohort){
		"missing opt-in":     func(c *observerPressureCohort) { c.monitoring.Enabled = false },
		"transport off":      func(c *observerPressureCohort) { c.transport.Enabled = false },
		"other host":         func(c *observerPressureCohort) { c.host = "other" },
		"unusable host":      func(c *observerPressureCohort) { c.host, c.monitoring.Enrollment.HostID = "../east", "../east" },
		"no review revision": func(c *observerPressureCohort) { c.monitoring.Enrollment.ReviewRevision = "" },
		"no active version":  func(c *observerPressureCohort) { c.monitoring.Enrollment.ConnectionRevision = 0 },
		"no boot":            func(c *observerPressureCohort) { c.monitoring.Observer.BootID = "" },
		"other mode":         func(c *observerPressureCohort) { c.monitoring.Observer.Mode = "legacy" },
		"legacy user":        func(c *observerPressureCohort) { c.transport.Target.User = "garm-inventory" },
		"DNS name":           func(c *observerPressureCohort) { c.transport.Target.Address = "other.invalid" },
		"mapped alias":       func(c *observerPressureCohort) { c.transport.Target.Address = "::ffff:192.0.2.10" },
		"no port":            func(c *observerPressureCohort) { c.transport.Target.Port = 0 },
		"not exact key":      func(c *observerPressureCohort) { c.transport.Target.HostKey += c.transport.Target.HostKey },
		"other pin":          func(c *observerPressureCohort) { c.transport.Pins.ClientSPKISHA256 = c.transport.Pins.ServerSPKISHA256 },
		"reviewer empty":     func(c *observerPressureCohort) { c.observerReviewer = nil },
	} {
		t.Run(name, func(t *testing.T) {
			a := observerPressureFixture(t, "east", "192.0.2.10", 10)
			change(&a)
			if v, err := freezeObserverPressureCohorts([]observerPressureCohort{a}, nil, nil); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("invalid cohort was accepted")
			}
		})
	}
}

func TestObserverPressureConfigRefusesHostTargetAndKeyRoleOverlaps(t *testing.T) {
	a := observerPressureFixture(t, "east", "192.0.2.10", 10)
	b := observerPressureFixture(t, "west", "192.0.2.11", 20)
	reject := func(in []observerPressureCohort, pins, aliases []string) {
		t.Helper()
		if v, err := freezeObserverPressureCohorts(in, pins, aliases); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("overlap or excessive scope was accepted")
		}
	}
	reject(make([]observerPressureCohort, maxObserverPressureCohorts+1), nil, nil)
	reject([]observerPressureCohort{a, a}, nil, nil)
	self := b
	self.transport.Target.Address = a.transport.Target.Address
	reject([]observerPressureCohort{a, self}, nil, nil)
	self = b
	self.observerReviewer = a.enrollmentReviewer
	reject([]observerPressureCohort{a, self}, nil, nil)
	self = b
	self.enrollmentReviewer = observerPressureFixturePublicKey(11) // East SSH server.
	reject([]observerPressureCohort{a, self}, nil, nil)
	self = b
	self.monitoring.Enrollment.DaemonSPKISHA256 = a.monitoring.Enrollment.DaemonSPKISHA256
	reject([]observerPressureCohort{a, self}, nil, nil)
	self = b
	self.transport.Target.CredentialRef = a.transport.Target.CredentialRef
	reject([]observerPressureCohort{a, self}, nil, nil)
	reject([]observerPressureCohort{a}, []string{a.transport.Pins.ClientSPKISHA256}, nil)
	reject([]observerPressureCohort{a}, []string{observerPressureReviewerPin(a.observerReviewer)}, nil)
	reject([]observerPressureCohort{a}, nil, []string{a.transport.Target.CredentialRef})
}

func TestObserverPressureConfigRefusesParseableShortRSAHostKey(t *testing.T) {
	c := observerPressureFixture(t, "east", "192.0.2.10", 10)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pin := observerPressureDERPin(&key.PublicKey)
	if pin == "" {
		t.Fatal("synthetic public key has no DER pin")
	}
	c.transport.Target.HostKey = string(ssh.MarshalAuthorizedKey(pub))
	c.transport.Pins.ServerSPKISHA256 = pin
	c.monitoring.Observer.ServerSPKISHA256 = pin
	// The key parses and matches both configured pins, but the exact
	// pressure transport refuses the algorithm parameters before any dial.
	if v, err := freezeObserverPressureCohorts([]observerPressureCohort{c}, nil, nil); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("RSA below the pressure transport minimum was accepted")
	}
}
