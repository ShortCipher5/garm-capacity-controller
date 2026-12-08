//go:build linux

package incussetup

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	tier2MonitorInstalledReceipt    = "/etc/garm/tier2-monitor-inspect.json"
	tier2MonitorInstalledExecutable = "/usr/local/libexec/garm/garm-tier2-monitor-inspect"
	tier2MonitorInstalledProfile    = "garm-tier2-monitor-inventory-linux/v1"
)

var errTier2MonitorProbeUnavailable = errors.New("commissioned monitor inventory unavailable")

var tier2MonitorAlternateSlots = []string{
	"usr/local/bin/capacity-host-inventory",
	"usr/bin/capacity-host-inventory",
	"opt/garm/capacity-host-inventory",
	"etc/systemd/system/garm-host-pressure.service",
	"lib/systemd/system/garm-host-pressure.service",
}

type tier2MonitorInstalledReceiptBody struct {
	Protocol             string `json:"protocol"`
	Profile              string `json:"profile"`
	Enabled              bool   `json:"enabled"`
	TargetID             string `json:"target_id"`
	TargetHostSHA256     string `json:"target_host_sha256"`
	MachineIDSHA256      string `json:"machine_id_sha256"`
	BootID               string `json:"boot_id"`
	ExecutableSHA256     string `json:"executable_sha256"`
	CollectorSHA256      string `json:"collector_sha256"`
	RestrictedWiringPath string `json:"restricted_wiring_path"`
	RestrictedCommand    string `json:"restricted_command"`
	ExpiresUnixMS        int64  `json:"expires_unix_ms"`
}

// RunTier2InstalledMonitorProbe executes the zero-argument, static read-only
// host monitor inventory check. It never spawns a child, executes the
// collector, opens a shell, or modifies host state.
func RunTier2InstalledMonitorProbe(ctx context.Context, input io.Reader, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || input == nil || output == nil {
		return errTier2MonitorProbeUnavailable
	}
	receipt, ok := rootBridgeWitnessFile(tier2MonitorInstalledReceipt, 8192)
	if !ok {
		return errTier2MonitorProbeUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(raw) > 8192 || ctx.Err() != nil {
		return errTier2MonitorProbeUnavailable
	}
	rootFD, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return errTier2MonitorProbeUnavailable
	}
	defer unix.Close(rootFD)
	reply, err := serveTier2InstalledMonitorProbe(ctx, raw, receipt, time.Now,
		func() (string, error) { return readLocalTier2Boot() },
		func(scope context.Context, pin string) bool { return proveTier2MonitorStaticRuntime(scope, pin) },
		func(scope context.Context, deployed tier2MonitorInstalledReceiptBody) (tier2MonitorObservedHost, error) {
			return observeTier2LocalMonitorHost(scope, rootFD, 0, deployed)
		})
	if err != nil || ctx.Err() != nil {
		return errTier2MonitorProbeUnavailable
	}
	n, err := output.Write(reply)
	if err != nil || n != len(reply) {
		return errTier2MonitorProbeUnavailable
	}
	return nil
}

type tier2MonitorObservedHost struct {
	MachineIDSHA256 string
	ArtifactSHA256  string
	Complete        bool
	Installed       bool
	ActivationKnown bool
	Active          bool
}

func serveTier2InstalledMonitorProbe(ctx context.Context, raw, receipt []byte, clock func() time.Time,
	readBoot func() (string, error), proveRuntime func(context.Context, string) bool,
	observe func(context.Context, tier2MonitorInstalledReceiptBody) (tier2MonitorObservedHost, error),
) ([]byte, error) {
	var req tier2MonitorProbeRequest
	var deployed tier2MonitorInstalledReceiptBody
	if ctx == nil || ctx.Err() != nil || !exactTier2ProbeJSON(raw, &req) || !exactTier2ProbeJSON(receipt, &deployed) ||
		req.Protocol != tier2MonitorProbeProtocol || !req.Policy.Valid() ||
		req.Policy.ReceiptSHA256 != tier2StorageDigest(receipt) ||
		deployed.Protocol != tier2MonitorProbeProtocol || deployed.Profile != tier2MonitorInstalledProfile || !deployed.Enabled ||
		!bridgeTargetIDPattern.MatchString(deployed.TargetID) || !positiveTier2Pin(deployed.TargetHostSHA256) ||
		!positiveTier2Pin(deployed.MachineIDSHA256) || !cleanBootID.MatchString(deployed.BootID) ||
		deployed.BootID == "00000000-0000-0000-0000-000000000000" ||
		!positiveTier2Pin(deployed.ExecutableSHA256) || !positiveTier2Pin(deployed.CollectorSHA256) ||
		!validTier2MonitorWiringConfig(deployed.RestrictedWiringPath, deployed.RestrictedCommand) {
		return nil, errTier2MonitorProbeUnavailable
	}
	ch := req.Challenge
	before := clock().UnixMilli()
	if ch.Protocol != tier2MonitorProbeProtocol || ch.TargetID != deployed.TargetID ||
		ch.HostSHA256 != deployed.TargetHostSHA256 || !positiveTier2Pin(ch.Nonce) ||
		ch.Collector != Tier2PressureCollector ||
		ch.NotBeforeUnixMS <= 0 || ch.ExpiresUnixMS <= ch.NotBeforeUnixMS ||
		ch.ExpiresUnixMS-ch.NotBeforeUnixMS > tier2MonitorProbeBudget.Milliseconds() ||
		before < ch.NotBeforeUnixMS || before >= ch.ExpiresUnixMS || before >= deployed.ExpiresUnixMS {
		return nil, errTier2MonitorProbeUnavailable
	}
	bootBefore, err := readBoot()
	if err != nil || !cleanBootID.MatchString(bootBefore) || bootBefore == "00000000-0000-0000-0000-000000000000" {
		return nil, errTier2MonitorProbeUnavailable
	}
	scope, cancel := context.WithDeadline(ctx, time.UnixMilli(min(ch.ExpiresUnixMS, deployed.ExpiresUnixMS)))
	defer cancel()
	if !proveRuntime(scope, deployed.ExecutableSHA256) || scope.Err() != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	obs, err := observe(scope, deployed)
	if err != nil || scope.Err() != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	bootAfter, err := readBoot()
	after := clock().UnixMilli()
	if err != nil || bootAfter != bootBefore || after < before || after >= deployed.ExpiresUnixMS || after >= ch.ExpiresUnixMS {
		return nil, errTier2MonitorProbeUnavailable
	}
	reply, err := json.Marshal(tier2MonitorProbeReply{
		Protocol:        tier2MonitorProbeProtocol,
		RequestSHA256:   tier2StorageDigest(raw),
		MachineIDSHA256: obs.MachineIDSHA256,
		BootID:          bootBefore,
		Collector:       ch.Collector,
		ArtifactSHA256:  obs.ArtifactSHA256,
		Complete:        obs.Complete,
		Installed:       obs.Installed,
		ActivationKnown: obs.ActivationKnown,
		Active:          obs.Active,
	})
	if err != nil {
		return nil, errTier2MonitorProbeUnavailable
	}
	if _, ok := decodeTier2MonitorProbeReply(reply, raw, ch, time.UnixMilli(after)); !ok {
		return nil, errTier2MonitorProbeUnavailable
	}
	return reply, nil
}

func validTier2MonitorWiringConfig(path, command string) bool {
	return len(path) > 1 && len(path) <= 4096 && filepath.IsAbs(path) && filepath.Clean(path) == path &&
		!strings.ContainsAny(path, "\x00\n\r") &&
		len(command) > 1 && len(command) <= 256 && filepath.IsAbs(command) && filepath.Clean(command) == command &&
		!strings.ContainsAny(command, " \t\n\r\"'\\$`|;&<>()")
}

func observeTier2LocalMonitorHost(ctx context.Context, rootFD int, owner uint32, deployed tier2MonitorInstalledReceiptBody) (tier2MonitorObservedHost, error) {
	var out tier2MonitorObservedHost
	src := localTier2MonitorSource{root: rootFD, owner: owner}
	machineBefore, err := src.digest(ctx, "etc/machine-id", 128, false)
	if err != nil {
		return out, errTier2MonitorProbeUnavailable
	}
	out.MachineIDSHA256 = machineBefore

	slotState, artifactDigest := inspectTier2CollectorSlot(ctx, src, localTier2CollectorPath)
	switch slotState {
	case "present":
		out.Installed = true
		out.ArtifactSHA256 = artifactDigest
		out.Complete = true
		// Check fixed restricted SSH forced-command wiring read-only.
		wiringRel := strings.TrimPrefix(deployed.RestrictedWiringPath, "/")
		wired, known := inspectTier2RestrictedWiring(ctx, rootFD, owner, wiringRel, deployed.RestrictedCommand)
		out.ActivationKnown = known
		out.Active = known && wired
	case "absent":
		// Confirm absence only when every known alternate/service slot returns explicit ENOENT.
		allAbsent := true
		for _, alt := range tier2MonitorAlternateSlots {
			state := inspectTier2SlotExistence(rootFD, owner, alt)
			if state != "absent" {
				allAbsent = false
				break
			}
		}
		out.Installed = false
		out.Complete = allAbsent
	default:
		// Unreadable, wrong permissions, symlink, or unexpected file type stays unknown (incomplete).
		return out, errTier2MonitorProbeUnavailable
	}

	machineAfter, err := src.digest(ctx, "etc/machine-id", 128, false)
	if err != nil || machineAfter != machineBefore || ctx.Err() != nil {
		return tier2MonitorObservedHost{}, errTier2MonitorProbeUnavailable
	}
	return out, nil
}

func inspectTier2CollectorSlot(ctx context.Context, src localTier2MonitorSource, rel string) (string, string) {
	exists := inspectTier2SlotExistence(src.root, src.owner, rel)
	if exists == "absent" {
		return "absent", ""
	}
	if exists != "present" {
		return "unknown", ""
	}
	digest, err := src.digest(ctx, rel, maxLocalTier2CollectorBytes, true)
	if err != nil {
		return "unknown", ""
	}
	return "present", digest
}

func inspectTier2SlotExistence(rootFD int, owner uint32, rel string) string {
	parts := strings.Split(rel, "/")
	dirs := []int{rootFD}
	defer func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
	}()
	var rootStat unix.Stat_t
	if unix.Fstat(rootFD, &rootStat) != nil || !localTier2Protected(rootStat, owner, unix.S_IFDIR) {
		return "unknown"
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(dirs[len(dirs)-1], part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if errors.Is(err, unix.ENOENT) {
			return "absent"
		}
		if err != nil {
			return "unknown"
		}
		dirs = append(dirs, next)
		var st unix.Stat_t
		if unix.Fstat(next, &st) != nil || !localTier2Protected(st, owner, unix.S_IFDIR) {
			return "unknown"
		}
	}
	var leaf unix.Stat_t
	err := unix.Fstatat(dirs[len(dirs)-1], parts[len(parts)-1], &leaf, unix.AT_SYMLINK_NOFOLLOW)
	if errors.Is(err, unix.ENOENT) {
		return "absent"
	}
	if err != nil {
		return "unknown"
	}
	return "present"
}

// inspectTier2RestrictedWiring checks that the root-owned restricted
// authorized_keys file binds an ssh-ed25519 key strictly to the single fixed
// forced command with forwarding and PTY disabled.
func inspectTier2RestrictedWiring(ctx context.Context, rootFD int, owner uint32, rel, expectedCommand string) (active, known bool) {
	state := inspectTier2SlotExistence(rootFD, owner, rel)
	if state == "absent" {
		return false, true
	}
	if state != "present" {
		return false, false
	}
	raw, err := readLocalTier2ProtectedFile(ctx, rootFD, owner, rel, 16<<10)
	if err != nil {
		return false, false
	}
	wantPrefix := `command="` + expectedCommand + `",`
	requiredOpts := []string{"no-port-forwarding", "no-X11-forwarding", "no-agent-forwarding", "no-pty"}
	foundValid := false
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 3 {
			return false, false
		}
		opts := fields[0]
		if !strings.HasPrefix(opts, wantPrefix) || fields[1] != "ssh-ed25519" {
			// Any unrestricted or broader entry fails closed instead of adopting.
			return false, false
		}
		for _, reqOpt := range requiredOpts {
			if !strings.Contains(opts, reqOpt) {
				return false, false
			}
		}
		foundValid = true
	}
	return foundValid, true
}

func readLocalTier2ProtectedFile(ctx context.Context, rootFD int, owner uint32, rel string, limit int64) ([]byte, error) {
	parts := strings.Split(rel, "/")
	dirs := []int{rootFD}
	defer func() {
		for _, fd := range dirs[1:] {
			unix.Close(fd)
		}
	}()
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(dirs[len(dirs)-1], part, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		dirs = append(dirs, next)
		var st unix.Stat_t
		if unix.Fstat(next, &st) != nil || !localTier2Protected(st, owner, unix.S_IFDIR) {
			return nil, errTier2MonitorProbeUnavailable
		}
	}
	fd, err := unix.Openat(dirs[len(dirs)-1], parts[len(parts)-1], unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "tier2-monitor-wiring")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || !localTier2Protected(before, owner, unix.S_IFREG) ||
		before.Nlink != 1 || before.Size < 0 || before.Size > limit {
		return nil, errTier2MonitorProbeUnavailable
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(raw)) != before.Size || ctx.Err() != nil ||
		unix.Fstat(fd, &after) != nil || !localTier2ArtifactSame(before, after) {
		return nil, errTier2MonitorProbeUnavailable
	}
	return raw, nil
}

func proveTier2MonitorStaticRuntime(ctx context.Context, pin string) bool {
	if ctx.Err() != nil || !bridgeWitnessProtectedDirectory(filepath.Dir(tier2MonitorInstalledExecutable), 0) {
		return false
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, tier2MonitorInstalledExecutable, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "monitor-inspect-runtime")
	defer f.Close()
	var original, running, after, named unix.Stat_t
	same := func(a, b unix.Stat_t) bool {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Size == b.Size && a.Uid == b.Uid && a.Nlink == b.Nlink && a.Mtim == b.Mtim && a.Ctim == b.Ctim
	}
	if unix.Fstat(fd, &original) != nil || unix.Stat("/proc/self/exe", &running) != nil || !same(original, running) ||
		original.Mode&unix.S_IFMT != unix.S_IFREG || original.Mode&07022 != 0 || original.Mode&0111 == 0 ||
		original.Uid != 0 || original.Nlink != 1 || original.Size <= 0 || original.Size > 32<<20 || !tier2StaticELF(f) {
		return false
	}
	h := sha256.New()
	buf := make([]byte, 64<<10)
	section := io.NewSectionReader(f, 0, original.Size)
	for total := int64(0); total < original.Size; {
		if ctx.Err() != nil {
			return false
		}
		n, err := section.Read(buf)
		if n < 1 || err != nil {
			return false
		}
		_, _ = h.Write(buf[:n])
		total += int64(n)
	}
	return ctx.Err() == nil && hex.EncodeToString(h.Sum(nil)) == pin && unix.Fstat(fd, &after) == nil && same(original, after) &&
		unix.Lstat(tier2MonitorInstalledExecutable, &named) == nil && same(original, named) &&
		unix.Stat("/proc/self/exe", &running) == nil && same(original, running)
}
