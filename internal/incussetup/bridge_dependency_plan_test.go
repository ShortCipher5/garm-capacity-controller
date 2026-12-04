package incussetup

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func bridgeDependencyFixture(t *testing.T) BridgeDependencyPlanInput {
	t.Helper()
	host, err := ssh.NewPublicKey(ed25519.PublicKey(bytes.Repeat([]byte{0x13}, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	admin, err := ssh.NewPublicKey(ed25519.PublicKey(bytes.Repeat([]byte{0x37}, ed25519.PublicKeySize)))
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 3, 6, 30, 1, 37, time.UTC)
	pin := DebianBridgeArchivePin{
		Suite: "trixie", ReleaseSHA256: strings.Repeat("1", 64),
		IndexSHA256: strings.Repeat("2", 64), ArchiveSHA256: strings.Repeat("3", 64),
	}
	dependencyPin := pin
	dependencyPin.ArchiveSHA256 = strings.Repeat("4", 64)
	return BridgeDependencyPlanInput{
		TargetID: "debian-13",
		Target: Target{
			Address: "192.0.2.12", Port: 22, User: "setup",
			HostKey: string(ssh.MarshalAuthorizedKey(host)), AdminFingerprint: ssh.FingerprintSHA256(admin),
		},
		RecipeSHA256: strings.Repeat("a", 64), ObservationNonce: strings.Repeat("b", 64),
		Daemon: BridgeDaemonObservation{
			State: "pristine_missing_dnsmasq", Version: "6.0.4", CertificateSHA256: strings.Repeat("c", 64),
		},
		NativeArchitecture: "amd64", ObservedAt: at, ExpiresAt: at.Add(5 * time.Minute),
		Packages: []BridgeDependencyPackage{
			{Name: "libgmp10", Architecture: "amd64", RequiredBy: "dnsmasq-base",
				Before: BridgePackageInstalled, BeforeVersion: "2:6.3.0+dfsg-3", Action: BridgePackageKeep, Version: "2:6.3.0+dfsg-3"},
			{Name: "libnetfilter-conntrack3", Architecture: "amd64", RequiredBy: "dnsmasq-base",
				Before: BridgePackageAbsent, Action: BridgePackageInstall, Version: "1.0.9-6", Archive: dependencyPin},
			{Name: "dnsmasq-base", Architecture: "amd64", Before: BridgePackageAbsent,
				Action: BridgePackageInstall, Version: "2.91-1+deb13u2", Archive: pin},
		},
	}
}

func TestBridgeDependencyPlanCanonicalAndImmutable(t *testing.T) {
	in := bridgeDependencyFixture(t)
	p, err := FreezeBridgeDependencyPlan(in, in.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	const digest = "f046206416f26cb4b6ff9e78982eccca3a3c9e5bb82c1b1e50299754707ebfb1"
	if p.ReviewDigest() != digest || !strings.Contains(p.CanonicalJSON(), `"protocol":"incus-bridge-dependency/debian13/v1"`) ||
		strings.Contains(p.CanonicalJSON(), "ssh-ed25519") {
		t.Fatalf("unexpected canonical review: %s %s", p.ReviewDigest(), p.CanonicalJSON())
	}
	in.Packages[0], in.Packages[2] = in.Packages[2], in.Packages[0]
	zone := time.FixedZone("same instant", 8*60*60)
	in.ObservedAt, in.ExpiresAt = in.ObservedAt.In(zone), in.ExpiresAt.In(zone)
	q, err := FreezeBridgeDependencyPlan(in, in.ObservedAt)
	if err != nil || q.CanonicalJSON() != p.CanonicalJSON() || q.ReviewDigest() != digest {
		t.Fatalf("order or equivalent timezone changed the review: %v", err)
	}
	in.Packages[0].Archive.ArchiveSHA256 = strings.Repeat("5", 64)
	in.Packages[1].RequiredBy = "libgmp10"
	q, err = FreezeBridgeDependencyPlan(in, in.ObservedAt)
	if err != nil || q.ReviewDigest() == digest || p.ReviewDigest() != digest ||
		strings.Contains(p.CanonicalJSON(), strings.Repeat("5", 64)) {
		t.Fatalf("valid changed evidence did not bind separately: %v", err)
	}
}

func TestBridgeDependencyPlanBindsExactTargetAndObservedDaemon(t *testing.T) {
	in := bridgeDependencyFixture(t)
	old, err := FreezeBridgeDependencyPlan(in, in.ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*BridgeDependencyPlanInput){
		func(i *BridgeDependencyPlanInput) { i.TargetID = "debian-14" },
		func(i *BridgeDependencyPlanInput) { i.Target.Address = "192.0.2.13" },
		func(i *BridgeDependencyPlanInput) { i.Target.Port = 2222 },
		func(i *BridgeDependencyPlanInput) { i.Target.User = "other" },
		func(i *BridgeDependencyPlanInput) { i.Daemon.Version = "7.0.2" },
		func(i *BridgeDependencyPlanInput) { i.Daemon.CertificateSHA256 = strings.Repeat("d", 64) },
		func(i *BridgeDependencyPlanInput) { i.RecipeSHA256 = strings.Repeat("e", 64) },
		func(i *BridgeDependencyPlanInput) { i.ObservationNonce = strings.Repeat("f", 64) },
		func(i *BridgeDependencyPlanInput) { i.ExpiresAt = i.ExpiresAt.Add(-time.Second) },
		func(i *BridgeDependencyPlanInput) { i.Packages[1].RequiredBy = "libgmp10" },
		func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.ReleaseSHA256 = strings.Repeat("5", 64) },
		func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.IndexSHA256 = strings.Repeat("5", 64) },
		func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.ArchiveSHA256 = strings.Repeat("5", 64) },
	} {
		tweaked := bridgeDependencyFixture(t)
		change(&tweaked)
		p, err := FreezeBridgeDependencyPlan(tweaked, tweaked.ObservedAt)
		if err != nil || p.ReviewDigest() == old.ReviewDigest() {
			t.Fatalf("changed authority, observation or review bound not detected: %v", err)
		}
	}
}

func TestBridgeDependencyPlanReviewWindow(t *testing.T) {
	in := bridgeDependencyFixture(t)
	p, err := FreezeBridgeDependencyPlan(in, in.ObservedAt)
	var zero BridgeDependencyPlan
	if err != nil || zero.Current(in.ObservedAt) || zero.ReviewDigest() != "" ||
		p.Current(in.ObservedAt.Add(-time.Nanosecond)) || !p.Current(in.ObservedAt) ||
		!p.Current(in.ExpiresAt.Add(-time.Nanosecond)) || p.Current(in.ExpiresAt) {
		t.Fatalf("unexpected review window: %v", err)
	}
	for _, at := range []time.Time{time.Time{}, in.ObservedAt.Add(-time.Nanosecond), in.ExpiresAt, in.ExpiresAt.Add(time.Second)} {
		bad, err := FreezeBridgeDependencyPlan(in, at)
		if !errors.Is(err, ErrBridgeDependencyPlan) || bad.ReviewDigest() != "" {
			t.Fatalf("accepted stale review at %s", at)
		}
	}
	in.ExpiresAt = in.ExpiresAt.Add(time.Nanosecond)
	if _, err := FreezeBridgeDependencyPlan(in, in.ObservedAt); !errors.Is(err, ErrBridgeDependencyPlan) {
		t.Fatal("accepted a wider approval lifetime")
	}
}

func TestBridgeDependencyPlanRefusesUnsupportedOrAmbiguousClaims(t *testing.T) {
	cases := map[string]func(*BridgeDependencyPlanInput){
		"not directly configured target shape": func(i *BridgeDependencyPlanInput) { i.TargetID = "_/target" },
		"inventory role":                       func(i *BridgeDependencyPlanInput) { i.Target.User = "garm-inventory" },
		"wrong role fingerprint shape":         func(i *BridgeDependencyPlanInput) { i.Target.AdminFingerprint = "SHA256:" + strings.Repeat("?", 43) },
		"not actually observed pristine shape": func(i *BridgeDependencyPlanInput) { i.Daemon.State = "configured" },
		"unsupported daemon":                   func(i *BridgeDependencyPlanInput) { i.Daemon.Version = "8.0.0" },
		"noncanonical daemon pin":              func(i *BridgeDependencyPlanInput) { i.Daemon.CertificateSHA256 = strings.Repeat("A", 64) },
		"missing recipe pin":                   func(i *BridgeDependencyPlanInput) { i.RecipeSHA256 = "" },
		"missing nonce":                        func(i *BridgeDependencyPlanInput) { i.ObservationNonce = strings.Repeat("0", 64) },
		"foreign architecture":                 func(i *BridgeDependencyPlanInput) { i.Packages[1].Architecture = "arm64" },
		"native architecture unknown":          func(i *BridgeDependencyPlanInput) { i.NativeArchitecture = "all" },
		"virtual root":                         func(i *BridgeDependencyPlanInput) { i.Packages[2].Name = "dnsmasq-base-lua" },
		"missing direct root":                  func(i *BridgeDependencyPlanInput) { i.Packages = i.Packages[:2] },
		"unreachable package":                  func(i *BridgeDependencyPlanInput) { i.Packages[1].RequiredBy = "unrelated" },
		"cycle": func(i *BridgeDependencyPlanInput) {
			i.Packages[0].RequiredBy, i.Packages[1].RequiredBy = i.Packages[1].Name, i.Packages[0].Name
		},
		"duplicate package": func(i *BridgeDependencyPlanInput) { i.Packages = append(i.Packages, i.Packages[1]) },
		"duplicate archive bytes": func(i *BridgeDependencyPlanInput) {
			i.Packages[1].Archive.ArchiveSHA256 = i.Packages[2].Archive.ArchiveSHA256
		},
		"missing package status": func(i *BridgeDependencyPlanInput) { i.Packages[1].Before = "" },
		"contradictory absence":  func(i *BridgeDependencyPlanInput) { i.Packages[1].BeforeVersion = "1.0.9-5" },
		"remove":                 func(i *BridgeDependencyPlanInput) { i.Packages[0].Action = "remove" },
		"upgrade through keep":   func(i *BridgeDependencyPlanInput) { i.Packages[0].Version = "2:6.3.0+dfsg-4" },
		"install over existing":  func(i *BridgeDependencyPlanInput) { i.Packages[1].Before = BridgePackageInstalled },
		"reinstall":              func(i *BridgeDependencyPlanInput) { i.Packages[1].Action = "reinstall" },
		"service package":        func(i *BridgeDependencyPlanInput) { i.Packages[1].Name = "dnsmasq" },
		"incus install":          func(i *BridgeDependencyPlanInput) { i.Packages[1].Name = "incus-client" },
		"unapproved source":      func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.Suite = "stable" },
		"missing index pin":      func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.IndexSHA256 = "" },
		"missing archive pin":    func(i *BridgeDependencyPlanInput) { i.Packages[1].Archive.ArchiveSHA256 = "" },
		"invalid epoch":          func(i *BridgeDependencyPlanInput) { i.Packages[1].Version = "1:2:2.0" },
		"invalid revision":       func(i *BridgeDependencyPlanInput) { i.Packages[1].Version = "1.0.9-" },
		"oversized projection":   func(i *BridgeDependencyPlanInput) { i.Packages = make([]BridgeDependencyPackage, 49) },
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			in := bridgeDependencyFixture(t)
			change(&in)
			p, err := FreezeBridgeDependencyPlan(in, in.ObservedAt)
			if !errors.Is(err, ErrBridgeDependencyPlan) || p.ReviewDigest() != "" || p.CanonicalJSON() != "" {
				t.Fatalf("accepted unsupported package review: %v", err)
			}
		})
	}
}
