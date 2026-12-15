package hostinventory

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/ed25519key"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"github.com/ShortCipher5/garm-capacity-controller/internal/runnercpu"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
)

const SignedMetricsCommand = "garm-host-metrics-v2"
const signedMetricsDomain = "garm-capacity/host-os-observation/v2\x00"
const DefaultMetricsSeedFile = "/etc/garm-capacity/host-metrics.seed"

var ErrSignedMetrics = errors.New("signed host metrics unavailable")

type CPUCounters struct {
	Uptime    int64                         `json:"uptime_ms,omitempty"`
	Execution *uint64                       `json:"executing_bp,omitempty"`
	Runtime   *pressurepolicy.RuntimeReport `json:"runtime,omitempty"`
	At        int64                         `json:"at_ms"`
	Boot      string                        `json:"boot_sha256"`
	Online    int64                         `json:"online"`
	Ticks     [8]uint64                     `json:"ticks"`
	Inodes    *uint64                       `json:"root_free_inodes,omitempty"`
}

// OSMetrics describes authenticated host readings. Counters are optional for legacy signers.
type OSMetrics struct {
	Counters           *CPUCounters `json:"cpu_counters,omitempty"`
	ObservedUnixMillis int64        `json:"observed_unix_ms"`
	CPUWindowMillis    int64        `json:"cpu_window_ms,omitempty"`
	CPUNonIdleBP       *uint64      `json:"cpu_nonidle_bp,omitempty"`
	Load1Milli         *uint64      `json:"load_1_milli,omitempty"`
	Load5Milli         *uint64      `json:"load_5_milli,omitempty"`
	Load15Milli        *uint64      `json:"load_15_milli,omitempty"`
	RAMKiB             *uint64      `json:"ram_kib,omitempty"`
	AvailableRAMKiB    *uint64      `json:"available_ram_kib,omitempty"`
	RootKiB            *uint64      `json:"root_kib,omitempty"`
	AvailableRootKiB   *uint64      `json:"available_root_kib,omitempty"`
	DiskWindowMillis   int64        `json:"disk_window_ms,omitempty"`
	RootReadPerSecond  *uint64      `json:"root_read_bytes_per_second,omitempty"`
	RootWritePerSecond *uint64      `json:"root_write_bytes_per_second,omitempty"`
	IOStallBP          *uint16      `json:"io_some_avg10_bp,omitempty"`
	MemoryStallBP      *uint16      `json:"memory_some_avg10_bp,omitempty"`
}

func (m OSMetrics) Valid() bool {
	if c := m.Counters; c != nil {
		if r := c.Runtime; r != nil && len(r.DIR) > 0 && (r.Boot != c.Boot || !pressurepolicy.ValidDIR(r.DIR, r.Boundary) || r.Applied < 10*int64(len(r.DIR)) || r.Applied > r.Ceiling || r.Ceiling > 4096000) {
			return false
		}
		if c.Execution != nil && *c.Execution > 10000 || c.At <= 0 || c.At > m.ObservedUnixMillis || m.ObservedUnixMillis-c.At > 5000 || c.Online < 1 || c.Online > 4096 || !validMetricsChallenge(c.Boot) || c.Boot == strings.Repeat("0", 64) || m.CPUNonIdleBP == nil {
			return false
		}
	}
	if m.IOStallBP != nil && *m.IOStallBP > 10000 || m.MemoryStallBP != nil && *m.MemoryStallBP > 10000 {
		return false
	}
	if m.ObservedUnixMillis <= 0 || m.CPUNonIdleBP == nil && m.CPUWindowMillis != 0 ||
		m.CPUNonIdleBP != nil && (*m.CPUNonIdleBP > 10000 || !validMetricsWindow(m.CPUWindowMillis)) ||
		(m.RootReadPerSecond == nil) != (m.RootWritePerSecond == nil) ||
		m.RootReadPerSecond == nil && m.DiskWindowMillis != 0 ||
		m.RootReadPerSecond != nil && !validMetricsWindow(m.DiskWindowMillis) {
		return false
	}
	if m.RAMKiB != nil && (*m.RAMKiB == 0 || m.AvailableRAMKiB != nil && *m.AvailableRAMKiB > *m.RAMKiB) ||
		m.RootKiB != nil && (*m.RootKiB == 0 || m.AvailableRootKiB != nil && *m.AvailableRootKiB > *m.RootKiB) {
		return false
	}
	for _, value := range []*uint64{m.Load1Milli, m.Load5Milli, m.Load15Milli} {
		if value != nil && *value > 1_000_000_000 {
			return false
		}
	}
	for _, value := range []*uint64{m.RAMKiB, m.AvailableRAMKiB, m.RootKiB, m.AvailableRootKiB, m.RootReadPerSecond, m.RootWritePerSecond} {
		if value != nil && *value >= 1<<53 {
			return false
		}
	}
	return m.CPUNonIdleBP != nil || m.Load1Milli != nil || m.Load5Milli != nil || m.Load15Milli != nil ||
		m.RAMKiB != nil || m.AvailableRAMKiB != nil || m.RootKiB != nil || m.AvailableRootKiB != nil || m.RootReadPerSecond != nil || m.IOStallBP != nil || m.MemoryStallBP != nil
}

func validMetricsWindow(ms int64) bool { return ms >= 1000 && ms <= 5000 }

type signedMetricsPayload struct {
	Version   int       `json:"version"`
	Challenge string    `json:"challenge"`
	Metrics   OSMetrics `json:"metrics"`
}

type signedMetricsEnvelope struct {
	Payload   signedMetricsPayload `json:"payload"`
	Signature []byte               `json:"signature"`
}

func validMetricsChallenge(challenge string) bool {
	decoded, err := hex.DecodeString(challenge)
	return err == nil && len(decoded) == 32 && hex.EncodeToString(decoded) == challenge
}

// EncodeSignedMetrics seals one observed sample for a collector challenge.
func EncodeSignedMetrics(challenge string, sample OSMetrics, key ed25519.PrivateKey) ([]byte, error) {
	if !validMetricsChallenge(challenge) || !sample.Valid() || len(key) != ed25519.PrivateKeySize {
		return nil, ErrSignedMetrics
	}
	payload := signedMetricsPayload{Version: 2, Challenge: challenge, Metrics: sample}
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(key, append([]byte(signedMetricsDomain), raw...))
	return json.Marshal(signedMetricsEnvelope{Payload: payload, Signature: sig})
}

// VerifySignedMetrics admits only a canonical, signed response to the exact
// collector challenge in its requested time window. SSH peer pinning remains
// independent of this signed measurement role.
func VerifySignedMetrics(raw []byte, challenge string, pinned ed25519.PublicKey, started, received time.Time) (OSMetrics, error) {
	var envelope signedMetricsEnvelope
	if len(raw) == 0 || len(raw) > 4096 || !ed25519key.ValidPublicKey(pinned) || !validMetricsChallenge(challenge) ||
		started.IsZero() || received.Before(started) || json.Unmarshal(raw, &envelope) != nil {
		return OSMetrics{}, ErrSignedMetrics
	}
	canonical, err := json.Marshal(envelope)
	if err != nil || !bytes.Equal(canonical, raw) || envelope.Payload.Version != 2 ||
		envelope.Payload.Challenge != challenge || !envelope.Payload.Metrics.Valid() {
		return OSMetrics{}, ErrSignedMetrics
	}
	at := time.UnixMilli(envelope.Payload.Metrics.ObservedUnixMillis)
	if at.Before(started.Add(-2*time.Second)) || at.After(received.Add(time.Second)) {
		return OSMetrics{}, ErrSignedMetrics
	}
	payload, err := json.Marshal(envelope.Payload)
	if err != nil || !ed25519.Verify(pinned, append([]byte(signedMetricsDomain), payload...), envelope.Signature) {
		return OSMetrics{}, ErrSignedMetrics
	}
	return envelope.Payload.Metrics, nil
}

// WriteSignedMetricsRequest handles exactly one fixed-command request. The
// input is an opaque nonce and never controls device, path, or command choice.
func WriteSignedMetricsRequest(in io.Reader, out io.Writer, seedFile string) error {
	request, err := io.ReadAll(io.LimitReader(in, 66))
	if err != nil || len(request) != 65 || request[64] != '\n' || !validMetricsChallenge(string(request[:64])) {
		return ErrSignedMetrics
	}
	if seedFile == "" {
		seedFile = DefaultMetricsSeedFile
	}
	raw, err := securefiles.Read(seedFile, 65)
	if err != nil {
		return ErrSignedMetrics
	}
	defer clear(raw)
	encoded := bytes.TrimSuffix(raw, []byte{'\n'})
	for _, b := range encoded {
		if b >= 'A' && b <= 'F' {
			return ErrSignedMetrics
		}
	}
	seed, err := hex.AppendDecode(nil, encoded)
	if err != nil || len(seed) != ed25519.SeedSize {
		clear(seed)
		return ErrSignedMetrics
	}
	defer clear(seed)
	key := ed25519.NewKeyFromSeed(seed)
	defer clear(key)
	response, err := EncodeSignedMetrics(string(request[:64]), collectOSMetrics(), key)
	if err != nil {
		return ErrSignedMetrics
	}
	_, err = out.Write(response)
	return err
}

func collectOSMetrics() OSMetrics {
	before, _ := readBounded("/sys/devices/system/cpu/online")
	start := time.Now()
	first, firstOK := osTimes()
	firstDisk, diskOK := readRootDiskCounters()
	time.Sleep(time.Second)
	last, lastOK := osTimes()
	counterAt := time.Now().UnixMilli()
	window := time.Since(start).Milliseconds()
	lastDisk, lastDiskOK := readRootDiskCounters()
	after, _ := readBounded("/sys/devices/system/cpu/online")
	var out OSMetrics
	if firstOK && lastOK && bytes.Equal(before, after) && CPUs(string(before)) != nil && validMetricsWindow(window) {
		if idle := idleBasisPoints(first, last); idle != nil {
			busy := 10000 - *idle
			out.CPUNonIdleBP, out.CPUWindowMillis = &busy, window
			if os.Getenv("GARM_HOST_METRICS_COUNTERS") == "1" {
				if boot, err := readBounded("/proc/sys/kernel/random/boot_id"); err == nil && len(bytes.TrimSpace(boot)) == 36 {
					digest := sha256.Sum256(bytes.TrimSpace(boot))
					out.Counters = &CPUCounters{At: counterAt, Boot: hex.EncodeToString(digest[:]), Online: int64(*CPUs(string(after))), Ticks: last}
					var ts unix.Timespec
					if unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts) == nil {
						out.Counters.Uptime = ts.Nano() / 1e6
					}
					var executing, total uint64
					for i, v := range last {
						delta := v - first[i]
						total += delta
						if i != 3 && i != 4 && i != 7 {
							executing += delta
						}
					}
					if total > 0 && total <= 100000000 {
						bp := (executing*10000 + total - 1) / total
						out.Counters.Execution = &bp
					}
					out.Counters.Runtime = runnercpu.ReadReport(out.Counters.Boot)
					var fs unix.Statfs_t
					if unix.Statfs("/", &fs) == nil && fs.Files > 0 && fs.Ffree <= fs.Files {
						out.Counters.Inodes = &fs.Ffree
					}
				}
			}
		}
	}
	if diskOK && lastDiskOK {
		out.RootReadPerSecond, out.RootWritePerSecond, out.DiskWindowMillis = diskThroughput(firstDisk, lastDisk)
	}
	if load, err := readBounded("/proc/loadavg"); err == nil {
		out.Load1Milli, out.Load5Milli, out.Load15Milli = parseLoadAverages(load)
	}
	if raw, err := readBounded("/proc/pressure/io"); err == nil {
		if psi, err := hosthealth.ParseIOPressure(raw); err == nil {
			out.IOStallBP = &psi.Some.Avg10Hundredths
		}
	}
	if raw, err := readBounded("/proc/pressure/memory"); err == nil {
		if psi, err := hosthealth.ParseMemoryPressure(raw); err == nil {
			out.MemoryStallBP = &psi.Some.Avg10Hundredths
		}
	}
	values := Collect()
	out.RAMKiB, out.AvailableRAMKiB = values.RAM, values.AvailableRAM
	out.RootKiB, out.AvailableRootKiB = values.Disk, values.AvailableDisk
	out.ObservedUnixMillis = time.Now().UTC().UnixMilli()
	return out
}

func parseLoadAverages(raw []byte) (*uint64, *uint64, *uint64) {
	values := strings.Fields(string(raw))
	if len(values) != 5 {
		return nil, nil, nil
	}
	var loads [3]uint64
	for i := range loads {
		n, err := strconv.ParseFloat(values[i], 64)
		if err != nil || math.IsNaN(n) || n < 0 || n > 1_000_000 {
			return nil, nil, nil
		}
		loads[i] = uint64(math.Round(n * 1000))
	}
	return &loads[0], &loads[1], &loads[2]
}

type rootDiskCounters struct {
	major, minor uint32
	device       string
	read, write  uint64 // Linux diskstats units are always 512-byte sectors.
	at           time.Time
}

func readRootDiskCounters() (rootDiskCounters, bool) {
	var root unix.Stat_t
	if unix.Stat("/", &root) != nil || unix.Major(root.Dev) == 0 {
		return rootDiskCounters{}, false
	}
	raw, err := readBounded("/proc/diskstats")
	if err != nil {
		return rootDiskCounters{}, false
	}
	return parseRootDiskCounters(raw, unix.Major(root.Dev), unix.Minor(root.Dev), time.Now())
}

func parseRootDiskCounters(raw []byte, major, minor uint32, at time.Time) (rootDiskCounters, bool) {
	var result rootDiskCounters
	if major == 0 || len(raw) > 65536 {
		return result, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 || fields[0] != strconv.FormatUint(uint64(major), 10) || fields[1] != strconv.FormatUint(uint64(minor), 10) {
			continue
		}
		if len(fields) < 14 || result.device != "" {
			return rootDiskCounters{}, false
		}
		read, readErr := strconv.ParseUint(fields[5], 10, 64)
		write, writeErr := strconv.ParseUint(fields[9], 10, 64)
		if readErr != nil || writeErr != nil {
			return rootDiskCounters{}, false
		}
		result = rootDiskCounters{major, minor, fields[2], read, write, at}
	}
	return result, result.device != ""
}

func diskThroughput(before, after rootDiskCounters) (*uint64, *uint64, int64) {
	ms := after.at.Sub(before.at).Milliseconds()
	if !validMetricsWindow(ms) || before.major != after.major || before.minor != after.minor || before.device != after.device ||
		after.read < before.read || after.write < before.write {
		return nil, nil, 0
	}
	const multiplier = 512 * 1000
	read, write := after.read-before.read, after.write-before.write
	if read > math.MaxUint64/multiplier || write > math.MaxUint64/multiplier {
		return nil, nil, 0
	}
	read, write = read*multiplier/uint64(ms), write*multiplier/uint64(ms)
	if read >= 1<<53 || write >= 1<<53 {
		return nil, nil, 0
	}
	return &read, &write, ms
}

// ReadCPUSample reuses the authenticated inventory producer's local Linux
// measurements. The host service never retrieves a signing seed.
func ReadCPUSample() (pressurepolicy.Counter, error) {
	m := collectOSMetrics()
	if m.Counters == nil || !m.Valid() {
		return pressurepolicy.Counter{}, ErrSignedMetrics
	}
	c := m.Counters
	return pressurepolicy.Counter{Uptime: c.Uptime, At: c.At, Boot: c.Boot, Online: c.Online, Ticks: c.Ticks, Instant: m.CPUNonIdleBP, Execution: c.Execution, Memory: m.AvailableRAMKiB, Storage: m.AvailableRootKiB, Inodes: c.Inodes}, nil
}
