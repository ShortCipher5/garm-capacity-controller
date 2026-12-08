//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"debug/elf"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

const tier2StorageInstalledReceipt = "/etc/garm/tier2-storage-inspect.json"
const tier2StorageInstalledExecutable = "/usr/local/libexec/garm/garm-tier2-storage-inspect"
const tier2StorageInstalledProfile = "garm-tier2-storage-passive-linux/v1"

type tier2StorageInstalledReceiptBody struct {
	Protocol         string `json:"protocol"`
	Profile          string `json:"profile"`
	Enabled          bool   `json:"enabled"`
	TargetID         string `json:"target_id"`
	TargetHostSHA256 string `json:"target_host_sha256"`
	MachineIDSHA256  string `json:"machine_id_sha256"`
	ExecutableSHA256 string `json:"executable_sha256"`
	ExpiresUnixMS    int64  `json:"expires_unix_ms"`
}

// RunTier2InstalledStorageProbe is fixed-input, fixed-path and disabled
// unless commissioned through the protected deployment receipt. The Go
// executable is packaged as a statically linked binary. Installed code
// never launches a child, shell, package manager or storage command.
func RunTier2InstalledStorageProbe(ctx context.Context, input io.Reader, output io.Writer) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || input == nil || output == nil {
		return ErrTier2StorageObservation
	}
	receipt, ok := rootBridgeWitnessFile(tier2StorageInstalledReceipt, 8192)
	if !ok {
		return ErrTier2StorageObservation
	}
	raw, err := io.ReadAll(io.LimitReader(input, 8193))
	if err != nil || len(raw) > 8192 || ctx.Err() != nil {
		return ErrTier2StorageObservation
	}
	reply, err := serveTier2InstalledStorageProbe(ctx, raw, receipt, time.Now, func() ([]byte, bool) {
		return rootBridgeWitnessFile("/etc/machine-id", 128)
	}, proveTier2StaticRuntime, observeTier2PassiveStorage)
	if err != nil || ctx.Err() != nil {
		return ErrTier2StorageObservation
	}
	n, err := output.Write(reply)
	if err != nil || n != len(reply) {
		return ErrTier2StorageObservation
	}
	return nil
}

func serveTier2InstalledStorageProbe(ctx context.Context, raw, receipt []byte, clock func() time.Time, readMachine func() ([]byte, bool), proveRuntime func(context.Context, string) bool, observe func(context.Context, tier2StorageProbeRequest) (Tier2StorageInventory, bool, error)) ([]byte, error) {
	var req tier2StorageProbeRequest
	var deployed tier2StorageInstalledReceiptBody
	if ctx == nil || ctx.Err() != nil || !exactTier2ProbeJSON(raw, &req) || !exactTier2ProbeJSON(receipt, &deployed) || req.Protocol != tier2StorageProbeProtocol ||
		!req.Policy.Valid() || req.Policy.ReceiptSHA256 != tier2StorageDigest(receipt) ||
		deployed.Protocol != tier2StorageProbeProtocol || deployed.Profile != tier2StorageInstalledProfile || !deployed.Enabled ||
		!positiveTier2Pin(deployed.MachineIDSHA256) || !positiveTier2Pin(deployed.TargetHostSHA256) || !positiveTier2Pin(deployed.ExecutableSHA256) {
		return nil, ErrTier2StorageObservation
	}
	ch := req.Challenge
	before := clock().UnixMilli()
	if ch.Protocol != Tier2StorageObservationProtocol || ch.TargetID != deployed.TargetID || !bridgeTargetIDPattern.MatchString(ch.TargetID) || ch.HostSHA256 != deployed.TargetHostSHA256 ||
		ch.RecipeSHA256 != RecipeHash() || !positiveTier2Pin(ch.ObservationNonce) || !positiveTier2Pin(ch.IntentSHA256) ||
		ch.NotBeforeUnixMS <= 0 || ch.ExpiresUnixMS <= ch.NotBeforeUnixMS || ch.ExpiresUnixMS-ch.NotBeforeUnixMS > tier2StorageProbeBudget.Milliseconds() ||
		before < ch.NotBeforeUnixMS || before >= ch.ExpiresUnixMS || before >= deployed.ExpiresUnixMS ||
		(ch.IncusState == "configured" && (!positiveTier2Pin(ch.IncusCertificateSHA256) || !rootStorageDriver.MatchString(ch.RootDriver) || !pkgVersion.MatchString(req.IncusVersion))) ||
		!oneTier2Storage(ch.IncusState, "configured", "pristine", "pristine_missing_dnsmasq", "missing", "manual_review", "unsupported") {
		return nil, ErrTier2StorageObservation
	}
	id, ok := readMachine()
	if !ok || tier2StorageDigest(id) != deployed.MachineIDSHA256 {
		return nil, ErrTier2StorageObservation
	}
	scope, cancel := context.WithDeadline(ctx, time.UnixMilli(min(ch.ExpiresUnixMS, deployed.ExpiresUnixMS)))
	defer cancel()
	if !proveRuntime(scope, deployed.ExecutableSHA256) || scope.Err() != nil {
		return nil, ErrTier2StorageObservation
	}
	in, reobserved, err := observe(scope, req)
	after := clock().UnixMilli()
	direct := Tier2StorageProbeEvidence{Tools: in.Tools, Module: in.Module, Imported: in.Imported, Importables: in.Importables, IncusReobserved: reobserved}
	reply, marshalErr := json.Marshal(tier2StorageProbeReply{Protocol: tier2StorageProbeProtocol, RequestSHA256: tier2StorageDigest(raw), Evidence: direct, Inventory: in})
	afterID, ok := readMachine()
	if err != nil || marshalErr != nil || scope.Err() != nil || after < before || after >= deployed.ExpiresUnixMS || !ok || !bytes.Equal(id, afterID) {
		return nil, ErrTier2StorageObservation
	}
	if _, _, ok := decodeTier2StorageProbe(reply, raw, ch, time.UnixMilli(after)); !ok {
		return nil, ErrTier2StorageObservation
	}
	return reply, nil
}

// No launcher, loader or shared libraries are accepted in the installed
// passive profile. Check our running actual inode against the protected
// exact path and reviewer pin; do not infer executable bytes from argv.
func proveTier2StaticRuntime(ctx context.Context, pin string) bool {
	if ctx.Err() != nil || !bridgeWitnessProtectedDirectory(filepath.Dir(tier2StorageInstalledExecutable), 0) {
		return false
	}
	fd, e := unix.Openat2(unix.AT_FDCWD, tier2StorageInstalledExecutable, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if e != nil {
		return false
	}
	f := os.NewFile(uintptr(fd), "storage-inspect-runtime")
	defer f.Close()
	var original, running, after, named unix.Stat_t
	same := func(a, b unix.Stat_t) bool {
		return a.Dev == b.Dev && a.Ino == b.Ino && a.Mode == b.Mode && a.Size == b.Size && a.Uid == b.Uid && a.Nlink == b.Nlink && a.Mtim == b.Mtim && a.Ctim == b.Ctim
	}
	if unix.Fstat(fd, &original) != nil || unix.Stat("/proc/self/exe", &running) != nil || !same(original, running) ||
		original.Mode&unix.S_IFMT != unix.S_IFREG || original.Mode&07022 != 0 || original.Mode&0111 == 0 ||
		original.Uid != 0 || original.Nlink != 1 || original.Size <= 0 || original.Size > 32<<20 {
		return false
	}
	if !tier2StaticELF(f) {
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
		unix.Lstat(tier2StorageInstalledExecutable, &named) == nil && same(original, named) && unix.Stat("/proc/self/exe", &running) == nil && same(original, running)
}

func tier2StaticELF(content io.ReaderAt) bool {
	artifact, err := elf.NewFile(content)
	if err != nil {
		return false
	}
	defer artifact.Close()
	if artifact.Type != elf.ET_EXEC || artifact.Class != elf.ELFCLASS64 || artifact.Data != elf.ELFDATA2LSB ||
		!((runtime.GOARCH == "amd64" && artifact.Machine == elf.EM_X86_64) || (runtime.GOARCH == "arm64" && artifact.Machine == elf.EM_AARCH64)) {
		return false
	}
	load := false
	for _, p := range artifact.Progs {
		if p.Type == elf.PT_INTERP || p.Type == elf.PT_DYNAMIC {
			return false
		}
		load = load || p.Type == elf.PT_LOAD
	}
	return load
}

func observeTier2PassiveStorage(ctx context.Context, req tier2StorageProbeRequest) (Tier2StorageInventory, bool, error) {
	tools := "unknown"
	if bridgeWitnessProtectedDirectory("/usr/sbin", 0) {
		tools = passiveTier2Tools("/usr/sbin/zpool", "/usr/sbin/zfs", unix.Lstat)
	}
	in := Tier2StorageInventory{Tools: tools,
		Module: passiveTier2Module(), Imported: "unavailable", Importables: "not_observed", Pools: []Tier2ZFSObservedPool{}}
	if req.Challenge.IncusState != "configured" {
		return in, false, nil
	}
	root, err := observeTier2IncusRoot(ctx, req)
	if err != nil {
		return Tier2StorageInventory{}, false, err
	}
	in.IncusRoot = &root
	return in, true, nil
}

func passiveTier2Tools(a, b string, get func(string, *unix.Stat_t) error) string {
	var values [2]string
	for i, p := range []string{a, b} {
		var s unix.Stat_t
		switch e := get(p, &s); {
		case errors.Is(e, unix.ENOENT):
			values[i] = "absent"
		case e == nil && s.Mode&unix.S_IFMT == unix.S_IFREG && s.Uid == 0 && s.Mode&07022 == 0 && s.Mode&0111 != 0:
			values[i] = "present"
		default:
			values[i] = "unknown"
		}
	}
	if values[0] == values[1] {
		return values[0]
	}
	return "partial"
}

func passiveTier2Module() string {
	var fs unix.Statfs_t
	var meta unix.Stat_t
	if unix.Lstat("/sys/module", &meta) != nil || meta.Uid != 0 || meta.Mode&unix.S_IFMT != unix.S_IFDIR ||
		unix.Statfs("/sys/module", &fs) != nil || fs.Type != unix.SYSFS_MAGIC {
		return "unknown"
	}
	return tier2ModuleNodes(unix.Lstat)
}
func tier2ModuleNodes(get func(string, *unix.Stat_t) error) string {
	var module, device unix.Stat_t
	a, b := get("/sys/module/zfs", &module), get("/dev/zfs", &device)
	if errors.Is(a, unix.ENOENT) && errors.Is(b, unix.ENOENT) {
		return "unloaded"
	}
	if a == nil && b == nil && module.Uid == 0 && device.Uid == 0 && module.Mode&unix.S_IFMT == unix.S_IFDIR && device.Mode&unix.S_IFMT == unix.S_IFCHR {
		return "loaded"
	}
	return "unknown"
}

func observeTier2IncusRoot(ctx context.Context, req tier2StorageProbeRequest) (Tier2IncusRootStorage, error) {
	const socketPath = "/var/lib/incus/unix.socket"
	original, ok := bridgeInstallSocket(socketPath)
	if !ok {
		return Tier2IncusRootStorage{}, ErrTier2StorageObservation
	}
	var pid atomic.Int32
	dial := func(scope context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(scope, "unix", socketPath)
		if err != nil {
			return nil, ErrTier2StorageObservation
		}
		un, ok := conn.(*net.UnixConn)
		if !ok {
			conn.Close()
			return nil, ErrTier2StorageObservation
		}
		raw, err := un.SyscallConn()
		if err != nil {
			conn.Close()
			return nil, ErrTier2StorageObservation
		}
		var u *unix.Ucred
		var se error
		err = raw.Control(func(fd uintptr) { u, se = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		named, safe := bridgeInstallSocket(socketPath)
		if err != nil || se != nil || u == nil || u.Uid != 0 || u.Pid <= 1 || (!safe || named.Ino != original.Ino || named.Dev != original.Dev) {
			conn.Close()
			return nil, ErrTier2StorageObservation
		}
		if !pid.CompareAndSwap(0, u.Pid) && pid.Load() != u.Pid {
			conn.Close()
			return nil, ErrTier2StorageObservation
		}
		return conn, nil
	}
	transport := &http.Transport{DisableKeepAlives: true, DialContext: dial}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return ErrTier2StorageObservation }}
	fetch := func(endpoint string) (json.RawMessage, error) {
		q, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://incus"+endpoint, nil)
		if err != nil {
			return nil, err
		}
		r, err := client.Do(q)
		if err != nil {
			return nil, err
		}
		defer r.Body.Close()
		raw, err := io.ReadAll(io.LimitReader(r.Body, 131073))
		named, safe := bridgeInstallSocket(socketPath)
		var reply struct {
			Type     string          `json:"type"`
			Status   int             `json:"status_code"`
			Metadata json.RawMessage `json:"metadata"`
		}
		if err != nil || ctx.Err() != nil || len(raw) > 131072 || r.StatusCode != 200 || !safe || named.Dev != original.Dev || named.Ino != original.Ino ||
			!uniqueBridgeInputJSONFields(raw) || json.Unmarshal(raw, &reply) != nil || reply.Type != "sync" || reply.Status != 200 || len(reply.Metadata) == 0 {
			return nil, ErrTier2StorageObservation
		}
		return reply.Metadata, nil
	}
	return parseTier2IncusRoot(req, fetch)
}

func parseTier2IncusRoot(req tier2StorageProbeRequest, fetch func(string) (json.RawMessage, error)) (Tier2IncusRootStorage, error) {
	var out Tier2IncusRootStorage
	fail := ErrTier2StorageObservation
	check := func() bool {
		raw, err := fetch("/1.0")
		var body struct {
			Environment struct {
				Certificate string `json:"certificate_fingerprint"`
				Version     string `json:"server_version"`
				Clustered   *bool  `json:"server_clustered"`
			} `json:"environment"`
		}
		return err == nil && json.Unmarshal(raw, &body) == nil && body.Environment.Certificate == req.Challenge.IncusCertificateSHA256 && body.Environment.Version == req.IncusVersion && body.Environment.Clustered != nil && !*body.Environment.Clustered
	}
	if !check() {
		return out, fail
	}
	raw, err := fetch("/1.0/profiles/default")
	var profile struct {
		Name    string                       `json:"name"`
		Devices map[string]map[string]string `json:"devices"`
	}
	if err != nil || json.Unmarshal(raw, &profile) != nil || profile.Name != "default" {
		return out, fail
	}
	name := ""
	for _, d := range profile.Devices {
		if d["type"] == "disk" && d["path"] == "/" {
			if name != "" || !tier2StorageName.MatchString(d["pool"]) {
				return out, fail
			}
			name = d["pool"]
		}
	}
	raw, err = fetch("/1.0/storage-pools?recursion=1")
	var pools []struct {
		Name   string            `json:"name"`
		Status string            `json:"status"`
		Driver string            `json:"driver"`
		Config map[string]string `json:"config"`
	}
	if name == "" || err != nil || json.Unmarshal(raw, &pools) != nil {
		return out, fail
	}
	for _, p := range pools {
		if p.Name != name {
			continue
		}
		if out.Pool != "" || p.Status != "Created" || p.Driver != req.Challenge.RootDriver {
			return Tier2IncusRootStorage{}, fail
		}
		out = Tier2IncusRootStorage{Pool: p.Name, Driver: p.Driver, State: "created"}
		if p.Driver == "zfs" {
			source := p.Config["zfs.pool_name"]
			pool, _, _ := strings.Cut(source, "/")
			if source != p.Config["source"] || !tier2StorageName.MatchString(pool) || !tier2StorageDataset(pool, source) {
				return Tier2IncusRootStorage{}, fail
			}
			out.Dataset = source
		}
	}
	if out.Pool == "" || !check() {
		return Tier2IncusRootStorage{}, fail
	}
	return out, nil
}
