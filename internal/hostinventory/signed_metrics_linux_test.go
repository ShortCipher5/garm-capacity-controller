package hostinventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func TestSignedOSMetricsRejectsWrongKeyChallengeTimeAndNoncanonicalWire(t *testing.T) {
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	nonce := strings.Repeat("a", 64)
	zero := uint64(0)
	reading := OSMetrics{ObservedUnixMillis: now.UnixMilli(), CPUNonIdleBP: &zero, CPUWindowMillis: 1000}
	raw, err := EncodeSignedMetrics(nonce, reading, private)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := VerifySignedMetrics(raw, nonce, public, now.Add(-time.Second), now)
	if err != nil || verified.CPUNonIdleBP == nil || *verified.CPUNonIdleBP != 0 || verified.RootReadPerSecond != nil {
		t.Fatalf("verified measurement lost zero or reported a missing metric: %+v (%v)", verified, err)
	}
	for _, variant := range []struct {
		wire       []byte
		challenge  string
		pin        ed25519.PublicKey
		startShift time.Duration
	}{
		{raw, strings.Repeat("b", 64), public, -time.Second},
		{raw, nonce, other, -time.Second},
		{raw, nonce, public, 4 * time.Second},
		{bytes.Replace(raw, []byte(`"cpu_nonidle_bp":0`), []byte(`"cpu_nonidle_bp":1`), 1), nonce, public, -time.Second},
		{bytes.Replace(raw, []byte(`"version":2`), []byte(`"version":1,"version":2`), 1), nonce, public, -time.Second},
		{append([]byte("\n"), raw...), nonce, public, -time.Second},
	} {
		if _, err := VerifySignedMetrics(variant.wire, variant.challenge, variant.pin, now.Add(variant.startShift), now.Add(5*time.Second)); err == nil {
			t.Fatal("unsupported signature, requested observation time or wire was accepted")
		}
	}
}

func TestRootDiskThroughputUsesOneExactDeviceAndKernelSectors(t *testing.T) {
	start := time.Now()
	before, ok := parseRootDiskCounters([]byte("8 0 sda 0 0 500 0 0 0 500 0 0 0 0\n8 1 sda1 0 0 100 0 0 0 200 0 0 0 0\n"), 8, 1, start)
	if !ok {
		t.Fatal("exact root-device row absent")
	}
	after, ok := parseRootDiskCounters([]byte("8 1 sda1 0 0 300 0 0 0 700 0 0 0 0\n"), 8, 1, start.Add(2*time.Second))
	if !ok {
		t.Fatal("exact root-device row absent")
	}
	read, write, window := diskThroughput(before, after)
	if read == nil || *read != 51200 || write == nil || *write != 128000 || window != 2000 {
		t.Fatalf("unexpected 512-byte sector rates: %v %v %d", read, write, window)
	}
	after.read = 1
	if read, write, _ := diskThroughput(before, after); read != nil || write != nil {
		t.Fatal("counter reset yielded a throughput rate")
	}
	if _, ok := parseRootDiskCounters([]byte("0 1 overlay 0 0 100 0 0 0 200 0 0 0 0"), 0, 1, start); ok {
		t.Fatal("pseudo-filesystem qualified as a root block device")
	}
	one, five, fifteen := parseLoadAverages([]byte("0.00 1.25 3.00 1/35 1\n"))
	if one == nil || *one != 0 || five == nil || *five != 1250 || fifteen == nil || *fifteen != 3000 {
		t.Fatal("wrong load-average units")
	}
}

func TestSignedOSMetricsCounterIdentity(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	n := strings.Repeat("c", 64)
	z := uint64(0)
	c := &CPUCounters{Boot: strings.Repeat("d", 64), Online: 4, At: now.UnixMilli(), Ticks: [8]uint64{321, 4, 5, 200}, Inodes: &z}
	m := OSMetrics{Counters: c, ObservedUnixMillis: now.UnixMilli(), CPUNonIdleBP: &z, CPUWindowMillis: 1000}
	raw, err := EncodeSignedMetrics(n, m, key)
	if err != nil {
		t.Fatal(err)
	}
	sample, err := VerifySignedMetrics(raw, n, pub, now.Add(-time.Second), now)
	if err != nil || sample.Counters == nil || sample.Counters.Ticks != c.Ticks || sample.Counters.Inodes == nil {
		t.Fatal(err)
	}
	changed := bytes.Replace(raw, []byte("[321,"), []byte("[320,"), 1)
	if _, err := VerifySignedMetrics(changed, n, pub, now.Add(-time.Second), now); err == nil {
		t.Fatal("altered counter accepted")
	}
	id := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	c.Runtime = &pressurepolicy.RuntimeReport{Boot: c.Boot, Boundary: 17, At: c.At, Applied: 1000, Ceiling: 2000, DIR: []pressurepolicy.DIRSlice{{Name: "garmdira.slice", Inode: 17, Pools: []string{id}}}}
	raw, err = EncodeSignedMetrics(n, m, key)
	if err != nil {
		t.Fatal(err)
	}
	sample, err = VerifySignedMetrics(raw, n, pub, now.Add(-time.Second), now)
	if err != nil || !sample.Counters.Runtime.CoversDIR(id, "garmdira.slice") {
		t.Fatal("signed DIR evidence lost", err)
	}
	c.Runtime.DIR[0].Weight = 3
	c.Runtime.Floor = 50
	c.Runtime.Shares = []int64{1000}
	c.Runtime.Prior = []int64{900}
	c.Runtime.Usage = []int64{800}
	raw, err = EncodeSignedMetrics(n, m, key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifySignedMetrics(raw, n, pub, now.Add(-time.Second), now); err != nil {
		t.Fatal(err)
	}
	c.Runtime.Shares[0]++
	if m.Valid() {
		t.Fatal("unbalanced distribution")
	}
	c.Runtime.Shares[0]--
	c.Runtime.DIR[0].Inode++
	if m.Valid() {
		t.Fatal("unbound quota readback")
	}
	c.Runtime = nil
	c.At -= 6000
	if m.Valid() {
		t.Fatal("unrelated counter reading accepted")
	}
}
