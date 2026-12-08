//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func observerPressureManifestFixture(t *testing.T) (observerPressureManifest, observerPressureManifestApproval, time.Time) {
	t.Helper()
	now := time.Unix(1_800_000_000, 0).UTC()
	m := observerPressureManifest{
		Version: observerPressureManifestVersion, NotBeforeUnix: now.Unix(), ExpiresUnix: now.Add(time.Hour).Unix(),
	}
	for _, c := range []observerPressureCohort{
		observerPressureFixture(t, "west", "192.0.2.11", 20),
		observerPressureFixture(t, "east", "192.0.2.10", 10),
	} {
		m.Cohorts = append(m.Cohorts, observerPressureManifestCohort{
			Host: c.host, Monitoring: c.monitoring, Transport: c.transport,
			EnrollmentReviewer: c.enrollmentReviewer, ObserverReviewer: c.observerReviewer,
		})
	}
	a := observerPressureManifestApproval{
		hosts: []string{"east", "west"}, reservedSPKIs: []string{}, reservedAliases: []string{},
	}
	a.digest = sha256.Sum256(marshalObserverPressureManifest(t, m))
	return m, a, now
}

func marshalObserverPressureManifest(t *testing.T, m observerPressureManifest) []byte {
	t.Helper()
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestObserverPressureManifestFreezesExactApprovedHostCohort(t *testing.T) {
	m, approval, now := observerPressureManifestFixture(t)
	raw := marshalObserverPressureManifest(t, m)
	out, err := preflightObserverPressureManifest(raw, approval, now)
	if err != nil || len(out) != 2 || out[0].host != "east" || out[1].host != "west" {
		t.Fatalf("approved exact manifest was refused: %v", err)
	}
	// These are existing Incus identities, not reusable pressure keys.
	approval.reservedSPKIs = []string{out[0].monitoring.Enrollment.DaemonSPKISHA256}
	if _, err := preflightObserverPressureManifest(raw, approval, now); err != nil {
		t.Fatalf("explicit existing Incus reservation was refused: %v", err)
	}
}

func TestObserverPressureManifestRejectsUnapprovedInputs(t *testing.T) {
	for name, mutate := range map[string]func(*observerPressureManifestApproval, observerPressureManifest){
		"different digest": func(a *observerPressureManifestApproval, _ observerPressureManifest) { a.digest[0] ^= 1 },
		"missing digest":   func(a *observerPressureManifestApproval, _ observerPressureManifest) { a.digest = [sha256.Size]byte{} },
		"not exact cohort": func(a *observerPressureManifestApproval, _ observerPressureManifest) {
			a.hosts = []string{"east", "other"}
		},
		"partial cohort": func(a *observerPressureManifestApproval, _ observerPressureManifest) { a.hosts = []string{"east"} },
		"duplicate approval": func(a *observerPressureManifestApproval, _ observerPressureManifest) {
			a.hosts = []string{"east", "east"}
		},
		"missing pins":    func(a *observerPressureManifestApproval, _ observerPressureManifest) { a.reservedSPKIs = nil },
		"missing aliases": func(a *observerPressureManifestApproval, _ observerPressureManifest) { a.reservedAliases = nil },
		"reserved SSH key": func(a *observerPressureManifestApproval, m observerPressureManifest) {
			a.reservedSPKIs = []string{m.Cohorts[0].Transport.Pins.ClientSPKISHA256}
		},
		"reserved SSH alias": func(a *observerPressureManifestApproval, m observerPressureManifest) {
			a.reservedAliases = []string{m.Cohorts[0].Transport.Target.CredentialRef}
		},
	} {
		t.Run(name, func(t *testing.T) {
			m, a, now := observerPressureManifestFixture(t)
			mutate(&a, m)
			if v, err := preflightObserverPressureManifest(marshalObserverPressureManifest(t, m), a, now); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("unapproved manifest accepted")
			}
		})
	}
}

func TestObserverPressureManifestRejectsMalformedAuthenticatedBytes(t *testing.T) {
	m, a, now := observerPressureManifestFixture(t)
	raw := marshalObserverPressureManifest(t, m)
	for name, body := range map[string][]byte{
		"unknown field":       append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"extra":true}`)...),
		"embedded field":      bytes.Replace(raw, []byte(`"monitoring":{`), []byte(`"monitoring":{"extra":true,`), 1),
		"inline reservations": append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"reservedSPKIs":[]}`)...),
		"duplicate version":   append(bytes.Clone(raw[:len(raw)-1]), []byte(`,"version":1}`)...),
		"case alias":          bytes.Replace(raw, []byte(`"version"`), []byte(`"Version"`), 1),
		"wrong version":       bytes.Replace(raw, []byte(`"version":1`), []byte(`"version":2`), 1),
		"trailing byte":       append(bytes.Clone(raw), '\n'),
		"oversized":           make([]byte, maxObserverPressureManifestBytes+1),
	} {
		t.Run(name, func(t *testing.T) {
			a.digest = sha256.Sum256(body)
			if v, err := preflightObserverPressureManifest(body, a, now); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatal("malformed authenticated bytes accepted")
			}
		})
	}
}

func TestObserverPressureManifestRejectsExpiredFutureAndOverbroadValidity(t *testing.T) {
	m, a, now := observerPressureManifestFixture(t)
	raw := marshalObserverPressureManifest(t, m)
	for _, invalid := range []time.Time{time.Time{}, now.Add(-time.Second), time.Unix(m.ExpiresUnix, 0)} {
		if v, err := preflightObserverPressureManifest(raw, a, invalid); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatal("invalid validity window accepted")
		}
	}
	m.ExpiresUnix = m.NotBeforeUnix + int64(maxObserverPressureManifestAge/time.Second) + 1
	raw = marshalObserverPressureManifest(t, m)
	a.digest = sha256.Sum256(raw)
	if v, err := preflightObserverPressureManifest(raw, a, now); v != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatal("overbroad validity window accepted")
	}
}

func TestObserverPressureApprovedHistoryRetentionWire(t *testing.T) {
	m, a, now := observerPressureManifestFixture(t)
	m.ExpiresUnix = now.Add(time.Minute).Unix() // authority lifetime is not the row TTL
	for _, tc := range []struct {
		version int
		suffix  string
		want    time.Duration
		ok      bool
	}{
		{1, "", 0, true},
		{2, "", 0, true},
		{2, `,"host_history_retention_seconds":1`, time.Second, true},
		{2, `,"host_history_retention_seconds":3600`, time.Hour, true},
		{1, `,"host_history_retention_seconds":1`, 0, false},
		{2, `,"host_history_retention_seconds":0`, 0, false},
		{2, `,"host_history_retention_seconds":-1`, 0, false},
		{2, `,"host_history_retention_seconds":3601`, 0, false},
		{2, `,"host_history_retention_seconds":null`, 0, false},
		{2, `,"host_history_retention_seconds":1.0`, 0, false},
		{2, `,"host_history_retention_seconds":1,"host_history_retention_seconds":1`, 0, false},
		{3, "", 0, false},
	} {
		m.Version = tc.version
		raw := marshalObserverPressureManifest(t, m)
		raw = append(raw[:len(raw)-1], tc.suffix+"}"...)
		a.digest = sha256.Sum256(raw)
		rows, got, err := preflightObserverPressureManifestWithRetention(raw, a, now)
		if tc.ok {
			if err != nil || len(rows) != 2 || got != tc.want {
				t.Fatalf("version %d suffix %q: rows=%d ttl=%v err=%v", tc.version, tc.suffix, len(rows), got, err)
			}
		} else if rows != nil || got != 0 || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatalf("accepted invalid version %d suffix %q", tc.version, tc.suffix)
		}
		if tc.version != 1 {
			if rows, err := preflightObserverPressureManifest(raw, a, now); rows != nil || err == nil {
				t.Fatal("current-only startup silently accepted a new manifest version")
			}
		}
		if tc.ok {
			a.digest[0] ^= 1
			if rows, ttl, err := preflightObserverPressureManifestWithRetention(raw, a, now); rows != nil || ttl != 0 || err == nil {
				t.Fatal("policy returned without exact manifest approval")
			}
		}
	}
}
