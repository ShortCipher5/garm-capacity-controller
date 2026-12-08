//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestTier2InstalledProbeWithholdsBeforeRuntimeObservation(t *testing.T) {
	now := time.Now().Truncate(time.Millisecond)
	target := tier2TestTarget(t)
	report := tier2Report("pristine", "")
	ch, ok := tier2StorageChallenge(target, "runner", tier2Intent(), report, now, now.Add(4*time.Second))
	if !ok {
		t.Fatal("challenge unavailable")
	}
	machine := []byte("fixture-machine-id")
	deployed := tier2StorageInstalledReceiptBody{Protocol: tier2StorageProbeProtocol, Profile: tier2StorageInstalledProfile,
		Enabled: true, TargetID: ch.TargetID, TargetHostSHA256: ch.HostSHA256, MachineIDSHA256: tier2StorageDigest(machine),
		ExecutableSHA256: strings.Repeat("a", 64), ExpiresUnixMS: now.Add(time.Minute).UnixMilli()}
	readMachine := func() ([]byte, bool) { return bytes.Clone(machine), true }
	proof := func(_ context.Context, pin string) bool { return pin == deployed.ExecutableSHA256 }
	inspected := 0
	observe := func(context.Context, tier2StorageProbeRequest) (Tier2StorageInventory, bool, error) {
		inspected++
		return Tier2StorageInventory{Tools: "present", Module: "unloaded", Imported: "unavailable", Importables: "not_observed", Pools: []Tier2ZFSObservedPool{}}, false, nil
	}
	toWire := func(d tier2StorageInstalledReceiptBody, c Tier2StorageChallenge) ([]byte, []byte) {
		r, _ := json.Marshal(d)
		raw, _ := json.Marshal(tier2StorageProbeRequest{Protocol: tier2StorageProbeProtocol, Challenge: c, IncusVersion: report.Version,
			Policy: Tier2StorageProbePolicy{ReceiptSHA256: tier2StorageDigest(r)}})
		return raw, r
	}
	raw, receipt := toWire(deployed, ch)
	response, err := serveTier2InstalledStorageProbe(t.Context(), raw, receipt, func() time.Time { return now }, readMachine, proof, observe)
	e, _, ok := decodeTier2StorageProbe(response, raw, ch, now)
	if err != nil || !ok || inspected != 1 || e.IncusReobserved || e.Importables != "not_observed" {
		t.Fatalf("%+v %v", e, err)
	}
	for _, vary := range []func(*tier2StorageInstalledReceiptBody, *Tier2StorageChallenge){
		func(d *tier2StorageInstalledReceiptBody, _ *Tier2StorageChallenge) { d.Enabled = false },
		func(d *tier2StorageInstalledReceiptBody, _ *Tier2StorageChallenge) {
			d.TargetHostSHA256 = strings.Repeat("b", 64)
		},
		func(d *tier2StorageInstalledReceiptBody, _ *Tier2StorageChallenge) {
			d.MachineIDSHA256 = strings.Repeat("b", 64)
		},
		func(d *tier2StorageInstalledReceiptBody, _ *Tier2StorageChallenge) {
			d.ExecutableSHA256 = strings.Repeat("b", 64)
		},
		func(_ *tier2StorageInstalledReceiptBody, c *Tier2StorageChallenge) { c.ExpiresUnixMS = now.UnixMilli() },
	} {
		d, c := deployed, ch
		vary(&d, &c)
		raw, r := toWire(d, c)
		result, err := serveTier2InstalledStorageProbe(t.Context(), raw, r, func() time.Time { return now }, readMachine, proof, observe)
		if err == nil || len(result) != 0 || inspected != 1 {
			t.Fatal("authorized probe without exact local custody")
		}
	}
}

func TestTier2PassiveModuleOnlyTreatsENOENTAsAbsent(t *testing.T) {
	lookup := func(a, b error) func(string, *unix.Stat_t) error {
		return func(name string, s *unix.Stat_t) error {
			if name == "/sys/module/zfs" {
				s.Mode = unix.S_IFDIR
				return a
			}
			s.Mode = unix.S_IFCHR
			return b
		}
	}
	if tier2ModuleNodes(lookup(nil, nil)) != "loaded" || tier2ModuleNodes(lookup(unix.ENOENT, unix.ENOENT)) != "unloaded" {
		t.Fatal("unexpected fixture module classification")
	}
	for _, e := range []error{unix.EIO, unix.EACCES, unix.EPERM} {
		if tier2ModuleNodes(lookup(e, unix.ENOENT)) != "unknown" {
			t.Fatal("read failure became absence")
		}
	}
}

func TestTier2RuntimeRejectsAnInterpreterOrDynamicLoader(t *testing.T) {
	var machine uint16
	switch runtime.GOARCH {
	case "amd64":
		machine = uint16(elf.EM_X86_64)
	case "arm64":
		machine = uint16(elf.EM_AARCH64)
	default:
		t.Skip("unqualified platform")
	}
	fake := func(kind elf.ProgType) []byte {
		b := make([]byte, 176)
		copy(b, []byte{0x7f, 'E', 'L', 'F', 2, 1, 1})
		binary.LittleEndian.PutUint16(b[16:], uint16(elf.ET_EXEC))
		binary.LittleEndian.PutUint16(b[18:], machine)
		binary.LittleEndian.PutUint32(b[20:], 1)
		binary.LittleEndian.PutUint64(b[32:], 64)
		binary.LittleEndian.PutUint16(b[52:], 64)
		binary.LittleEndian.PutUint16(b[54:], 56)
		binary.LittleEndian.PutUint16(b[56:], 2)
		binary.LittleEndian.PutUint32(b[64:], uint32(elf.PT_LOAD))
		binary.LittleEndian.PutUint32(b[120:], uint32(kind))
		return b
	}
	if !tier2StaticELF(bytes.NewReader(fake(elf.PT_NULL))) ||
		tier2StaticELF(bytes.NewReader(fake(elf.PT_INTERP))) ||
		tier2StaticELF(bytes.NewReader(fake(elf.PT_DYNAMIC))) ||
		tier2StaticELF(bytes.NewReader([]byte("#!/usr/bin/python3"))) {
		t.Fatal("static ELF check did not enforce boundary")
	}
}

func TestTier2PassiveIncusRootRechecksIdentityAndRejectsAmbiguousStorage(t *testing.T) {
	cert := strings.Repeat("a", 64)
	req := tier2StorageProbeRequest{Challenge: Tier2StorageChallenge{RootDriver: "zfs", IncusCertificateSHA256: cert}, IncusVersion: "7.0.2"}
	reads := 0
	source := "runners/guests"
	stale := false
	fetch := func(endpoint string) (json.RawMessage, error) {
		switch endpoint {
		case "/1.0":
			reads++
			if stale && reads > 1 {
				return []byte(`{"environment":{"server_version":"7.0.3"}}`), nil
			}
			return []byte(`{"environment":{"server_version":"7.0.2","server_clustered":false,"certificate_fingerprint":"` + cert + `"}}`), nil
		case "/1.0/profiles/default":
			return []byte(`{"name":"default","devices":{"root":{"type":"disk","path":"/","pool":"default"}}}`), nil
		case "/1.0/storage-pools?recursion=1":
			return []byte(`[{"name":"default","driver":"zfs","status":"Created","config":{"zfs.pool_name":"runners/guests","source":"` + source + `"}}]`), nil
		default:
			t.Fatal("unexpected local API operation")
			return nil, nil
		}
	}
	got, err := parseTier2IncusRoot(req, fetch)
	if err != nil || got.Dataset != source || reads != 2 {
		t.Fatalf("%+v %v", got, err)
	}
	source = "/dev/loop0"
	if _, err := parseTier2IncusRoot(req, fetch); err == nil {
		t.Fatal("ambiguous backing source accepted")
	}
	source = "runners/guests"
	stale = true
	reads = 0
	if _, err := parseTier2IncusRoot(req, fetch); err == nil {
		t.Fatal("changed daemon accepted")
	}
}
