//go:build linux && go1.26

package incussetup

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"
)

var errBridgeInstallOwnerUnconfirmed = errors.New("bridge installer cleanup is uncertain; retain original target intent")

func openBridgeInstallArchive(ctx context.Context, path string, review BridgeDependencyReview) (*os.File, error) {
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(path) || filepath.Clean(path) != path || len(path) > 4096 {
		return nil, ErrBridgePrerequisiteEvidence
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, err
	}
	src := os.NewFile(uintptr(fd), "root-approved-package-source")
	defer src.Close()
	var meta unix.Stat_t
	if unix.Fstat(fd, &meta) != nil || meta.Uid != uint32(os.Geteuid()) || meta.Mode&0077 != 0 {
		return nil, ErrBridgePrerequisiteEvidence
	}
	sealed, err := stageBridgePackageArchive(ctx, src, review)
	if err != nil {
		return nil, err
	}
	defer sealed.close()
	return sealed.take(ctx, review)
}

func bridgeLocalInstallerHostMatches(ctx context.Context, h BridgeDependencyReviewHost, p BridgePrerequisiteApplyPolicy) bool {
	if ctx == nil || ctx.Err() != nil || p.TargetID != h.Target.ID || !bridgeCanonicalSHA256(p.MachineIDSHA256) {
		return false
	}
	release, ok := rootBridgeWitnessFile("/usr/lib/os-release", 4096)
	if !ok || !bytes.Contains(append([]byte{'\n'}, release...), []byte("\nID=debian\n")) ||
		!bytes.Contains(append([]byte{'\n'}, release...), []byte("\nVERSION_ID=\"13\"\n")) {
		return false
	}
	machine, ok := rootBridgeWitnessFile("/etc/machine-id", 128)
	if !ok || bridgeWitnessDigest(machine) != p.MachineIDSHA256 {
		return false
	}
	host, ok := rootBridgeWitnessFile("/etc/ssh/ssh_host_ed25519_key.pub", 4096)
	if !ok {
		return false
	}
	key, err := hostbootstrap.PublicKey(string(host))
	if err != nil || key.Type() != ssh.KeyAlgoED25519 || ssh.FingerprintSHA256(key) != h.Target.HostKeyFingerprint {
		return false
	}
	return bridgeLocalInstallDaemonMatches(ctx, h.Daemon)
}

func bridgeInstallSocket(path string) (out unix.Stat_t, good bool) {
	if !bridgeWitnessProtectedDirectory(filepath.Dir(path), 0) || unix.Lstat(path, &out) != nil ||
		out.Mode&unix.S_IFMT != unix.S_IFSOCK || out.Uid != 0 || out.Nlink != 1 || out.Mode&0002 != 0 {
		return out, false
	}
	return out, true
}

// Read-only exact Unix peer. No TCP, PATH, CLI invocation, redirects, or
// credentials acquired from the target response.
func bridgeLocalInstallDaemonMatches(ctx context.Context, expected BridgeDaemonObservation) bool {
	const path = "/var/lib/incus/unix.socket"
	if ctx == nil || ctx.Err() != nil || !bridgeCanonicalSHA256(expected.CertificateSHA256) {
		return false
	}
	before, ok := bridgeInstallSocket(path)
	if !ok {
		return false
	}
	scope, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	transport := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
		if err != nil {
			return nil, err
		}
		un, ok := conn.(*net.UnixConn)
		if !ok {
			conn.Close()
			return nil, ErrBridgePrerequisiteEvidence
		}
		raw, err := un.SyscallConn()
		if err != nil {
			conn.Close()
			return nil, err
		}
		var peer *unix.Ucred
		var peerErr error
		err = raw.Control(func(fd uintptr) { peer, peerErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
		current, ok := bridgeInstallSocket(path)
		if err != nil || peerErr != nil || peer == nil || peer.Pid <= 1 || peer.Uid != 0 || !ok || current.Dev != before.Dev || current.Ino != before.Ino {
			conn.Close()
			return nil, ErrBridgePrerequisiteEvidence
		}
		return conn, nil
	}}
	defer transport.CloseIdleConnections()
	request, err := http.NewRequestWithContext(scope, http.MethodGet, "http://incus/1.0", nil)
	if err != nil {
		return false
	}
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error {
		return ErrBridgePrerequisiteEvidence
	}}
	response, err := client.Do(request)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	const limit = 64 << 10
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil || len(body) > limit || response.StatusCode != http.StatusOK || scope.Err() != nil {
		return false
	}
	var result struct {
		Type     string `json:"type"`
		Metadata struct {
			Environment struct {
				Certificate string `json:"certificate_fingerprint"`
				Version     string `json:"server_version"`
			} `json:"environment"`
		} `json:"metadata"`
	}
	after, ok := bridgeInstallSocket(path)
	return ok && after.Dev == before.Dev && after.Ino == before.Ino && scope.Err() == nil &&
		uniqueBridgeInputJSONFields(body) && json.Unmarshal(body, &result) == nil &&
		result.Type == "sync" && result.Metadata.Environment.Certificate == expected.CertificateSHA256 &&
		result.Metadata.Environment.Version == expected.Version
}

func bridgeSpendInstallAttempt(ctx context.Context, p BridgePrerequisiteApplyPolicy, s BridgePrerequisiteApplyStatement) (func(BridgePrerequisiteApplyResult) error, error) {
	if ctx == nil || ctx.Err() != nil || !bridgeCanonicalSHA256(s.AttemptSHA256) {
		return nil, ErrBridgePrerequisiteEvidence
	}
	raw, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	root, err := bridgeOpenInstallJournal(p)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	// The installed owner holds the lifetime flock on this directory. Also
	// hold its process-local dispatch latch while inspecting and appending;
	// after a process restart the durable journal, not that latch, rules.
	names, err := root.Readdirnames(bridgeInstallJournalMaxEntries + 1)
	if (err != nil && !errors.Is(err, io.EOF)) || !bridgeInstallJournalClosed(ctx, names, func(name string) ([]byte, error) {
		return bridgeReadInstallRecord(root, name)
	}) || ctx.Err() != nil {
		return nil, errBridgeInstallOwnerUnconfirmed
	}
	if err := bridgeWriteInstallRecordAt(root, s.AttemptSHA256+".started", raw); err != nil {
		return nil, err
	}
	return func(out BridgePrerequisiteApplyResult) error {
		if out.AttemptSHA256 != s.AttemptSHA256 || out.PlanSHA256 != s.PlanSHA256 ||
			out.State != BridgeApplyVerifiedFiniteClosure || !bridgeCanonicalSHA256(out.ClosureSHA256) {
			return ErrBridgePrerequisiteEvidence
		}
		body, err := json.Marshal(out)
		if err != nil {
			return err
		}
		return bridgeWriteInstallRecord(p, s.AttemptSHA256+".closed", body)
	}, nil
}

// Bound startup/restart inspection conservatively. An oversized or unknown
// journal holds new dispatch; it does not disable exact receipt lookup.
const bridgeInstallJournalMaxEntries = 2048

func bridgeInstallJournalClosed(ctx context.Context, names []string, read func(string) ([]byte, error)) bool {
	if ctx == nil || ctx.Err() != nil || read == nil || len(names) > bridgeInstallJournalMaxEntries-2 {
		return false
	}
	states := make(map[string]uint8, len(names))
	for _, name := range names {
		attempt, kind, ok := strings.Cut(name, ".")
		if ctx.Err() != nil || !ok || !bridgeCanonicalSHA256(attempt) {
			return false
		}
		var bit uint8
		switch kind {
		case "started":
			bit = 1
		case "closed":
			bit = 2
		default:
			return false
		}
		if states[attempt]&bit != 0 {
			return false
		}
		states[attempt] |= bit
	}
	for attempt, state := range states {
		if ctx.Err() != nil || state != 3 {
			return false
		}
		raw, err := read(attempt + ".started")
		var s BridgePrerequisiteApplyStatement
		if err != nil || json.Unmarshal(raw, &s) != nil || s.Protocol != bridgeInstallApprovalProtocol ||
			s.AttemptSHA256 != attempt || !bridgeCanonicalSHA256(s.PlanSHA256) {
			return false
		}
		out, err := bridgeInspectRetainedInstall(ctx, s, read)
		if err != nil || out.State != BridgeApplyVerifiedFiniteClosure {
			return false
		}
	}
	return ctx.Err() == nil
}

func bridgeWriteInstallRecord(p BridgePrerequisiteApplyPolicy, name string, raw []byte) error {
	root, err := bridgeOpenInstallJournal(p)
	if err != nil {
		return err
	}
	defer root.Close()
	return bridgeWriteInstallRecordAt(root, name, raw)
}

func bridgeWriteInstallRecordAt(root *os.File, name string, raw []byte) error {
	if len(raw) == 0 || len(raw) > bridgePrerequisiteWorkerLimit {
		return ErrBridgePrerequisiteEvidence
	}
	fd := int(root.Fd())
	file, err := unix.Openat(fd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(file), "bridge-install-retained-receipt")
	n, writeErr := f.Write(raw)
	syncErr, closeErr := f.Sync(), f.Close()
	if writeErr != nil || n != len(raw) || syncErr != nil || closeErr != nil || root.Sync() != nil {
		return errBridgeInstallOwnerUnconfirmed
	}
	return nil
}

func bridgeOpenInstallJournal(p BridgePrerequisiteApplyPolicy) (*os.File, error) {
	dir := p.JournalDirectory
	if !filepath.IsAbs(dir) || filepath.Clean(dir) != dir || dir == "/" || p.JournalDevice == 0 || p.JournalInode == 0 ||
		!bridgeWitnessProtectedDirectory(filepath.Dir(dir), 0) {
		return nil, ErrBridgePrerequisiteEvidence
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return nil, err
	}
	var identity unix.Stat_t
	if unix.Fstat(fd, &identity) != nil || identity.Dev != p.JournalDevice || identity.Ino != p.JournalInode ||
		identity.Mode != unix.S_IFDIR|0700 || identity.Uid != 0 {
		_ = unix.Close(fd)
		return nil, ErrBridgePrerequisiteEvidence
	}
	return os.NewFile(uintptr(fd), "bridge-install-retained-attempts"), nil
}

func bridgeReadInstallRecord(root *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(root.Fd()), name, unix.O_RDONLY|unix.O_NONBLOCK|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "bridge-install-retained-receipt")
	defer f.Close()
	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Uid != 0 || before.Mode != unix.S_IFREG|0600 ||
		before.Nlink != 1 || before.Size <= 0 || before.Size > bridgePrerequisiteWorkerLimit {
		return nil, ErrBridgePrerequisiteEvidence
	}
	raw, err := io.ReadAll(io.LimitReader(f, bridgePrerequisiteWorkerLimit+1))
	if err != nil || int64(len(raw)) != before.Size || unix.Fstat(fd, &after) != nil ||
		before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size ||
		before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return nil, ErrBridgePrerequisiteEvidence
	}
	return raw, nil
}

func bridgeLaunchReviewedInstall(ctx context.Context, s BridgePrerequisiteApplyStatement, version string, worker bridgeDPKGWorkerArtifact,
	archive *os.File, dir string, owner uint32, host func(context.Context) bool, proc *syscall.SysProcAttr, requireNamespaces bool) (after string, possible bool, resultErr error) {
	return bridgeLaunchReviewedInstallWithClosure(ctx, s, version, worker, archive, nil, nil, dir, owner, host, proc, requireNamespaces)
}

func bridgeLaunchReviewedInstallWithClosure(ctx context.Context, s BridgePrerequisiteApplyStatement, version string, worker bridgeDPKGWorkerArtifact,
	archive *os.File, confinedManifest *BridgeConfinedEffectManifest, depArchives []BoundedBridgePackageArchive,
	dir string, owner uint32, host func(context.Context) bool, proc *syscall.SysProcAttr, requireNamespaces bool) (after string, possible bool, resultErr error) {
	if ctx == nil || ctx.Err() != nil || host == nil || !bridgeDebianVersion(version) || archive == nil || proc == nil ||
		(requireNamespaces && (owner != 0 || !bridgeWitnessProtectedDirectory(dir, owner))) {
		return "", false, ErrBridgePrerequisiteEvidence
	}
	deadline, ok := ctx.Deadline()
	if !ok || !time.Now().Before(deadline) || !host(ctx) {
		return "", false, ErrBridgePrerequisiteEvidence
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, dir, &unix.OpenHow{Flags: unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS})
	if err != nil {
		return "", false, err
	}
	defer unix.Close(fd)
	files, err := bridgeDPKGOpenWitnessSources(fd, owner)
	if err != nil {
		return "", false, err
	}
	defer closeBridgeWitnessSources(files)
	if err := setBridgeDPKGWorkerLock(files[0], true); err != nil {
		return "", false, err
	}
	defer func() {
		if err := setBridgeDPKGWorkerLock(files[0], false); err != nil {
			after, resultErr = "", errors.Join(resultErr, errBridgeInstallOwnerUnconfirmed)
		}
	}()
	before, err := bridgeInspectInstallerDPKGState(ctx, files)
	if err != nil || before.packageRow.state != bridgeDPKGNotPresent ||
		fmt.Sprintf("%x", before.statusSHA256) != s.BeforeStatusSHA256 || !host(ctx) {
		return "", false, ErrBridgePrerequisiteEvidence
	}
	matchedRoot := func() bool {
		var pinned, observed unix.Stat_t
		return unix.Fstat(fd, &pinned) == nil && unix.Lstat(dir, &observed) == nil &&
			pinned.Dev == observed.Dev && pinned.Ino == observed.Ino && pinned.Uid == observed.Uid && pinned.Mode == observed.Mode
	}
	sameFrontend := func() bool {
		// Openat2 no-symlink check without creating or later closing another
		// FD to the active frontend lock inode (POSIX process-lock hazard).
		var pinned, named unix.Stat_t
		return unix.Fstat(int(files[0].Fd()), &pinned) == nil &&
			unix.Fstatat(fd, "lock-frontend", &named, unix.AT_SYMLINK_NOFOLLOW) == nil &&
			named.Ino == pinned.Ino && named.Dev == pinned.Dev && named.Uid == pinned.Uid &&
			named.Mode == pinned.Mode && named.Nlink == 1
	}
	if !matchedRoot() || !sameFrontend() || ctx.Err() != nil {
		return "", false, ErrBridgePrerequisiteEvidence
	}
	child, err := bridgeSpawnInstallWorker(ctx, deadline, s, version, worker, archive, confinedManifest, depArchives, proc, requireNamespaces, func() bool {
		return matchedRoot() && sameFrontend() && host(ctx)
	})
	if err != nil || !child {
		return "", child, err
	}
	if ctx.Err() != nil || !host(ctx) || !matchedRoot() || !sameFrontend() {
		return "", true, ErrBridgePrerequisiteEvidence
	}
	// The original frontend POSIX lock must survive while reopening status.
	// Exclude its own inode from all subsequently opened file descriptors.
	post, err := bridgeDPKGOpenWitnessSourcesExceptFrontend(fd, owner)
	if err != nil {
		return "", true, err
	}
	defer closeBridgeWitnessSources(post)
	live, err := bridgeInspectInstallerDPKGState(ctx, post)
	if err != nil || live.packageRow.state != bridgeDPKGInstalled || live.packageRow.version != version ||
		!matchedRoot() || !sameFrontend() || !host(ctx) || ctx.Err() != nil {
		return "", true, ErrBridgePrerequisiteEvidence
	}
	return fmt.Sprintf("%x", live.statusSHA256), true, nil
}

func bridgeInspectInstallerDPKGState(ctx context.Context, files [6]*os.File) (out bridgeDPKGWorkerCapture, resultErr error) {
	if ctx == nil || ctx.Err() != nil || files[1] == nil || files[2] == nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	for i := 1; i <= 2; i++ {
		f := files[i]
		if err := setBridgeDPKGWorkerLock(f, true); err != nil {
			return out, err
		}
		defer func() {
			if err := setBridgeDPKGWorkerLock(f, false); err != nil {
				out, resultErr = bridgeDPKGWorkerCapture{}, errors.Join(resultErr, errBridgeInstallOwnerUnconfirmed)
			}
		}()
	}
	status, err := readBridgeDPKGSnapshotCandidate(ctx, files[3])
	// Read only from the opened descriptors and require complete pending
	// directories; no release or configure-pending fallback.
	unincorp, statErr := bridgeDPKGStat(files[5])
	if err != nil || statErr != nil || !bridgeDPKGWorkerUpdatesEmpty(ctx, files[4]) ||
		!bridgeDPKGWorkerUnincorpEmpty(ctx, bridgeDPKGWorkerLockRef{files[5], unincorp}) {
		return out, ErrBridgePrerequisiteEvidence
	}
	row, err := inspectBridgeDPKGTriggerCandidate(status.raw, "amd64", []byte{})
	if err != nil || ctx.Err() != nil {
		return out, ErrBridgePrerequisiteEvidence
	}
	return bridgeDPKGWorkerCapture{statusSHA256: status.digest, packageRow: row.packageRow}, nil
}

func bridgeSpawnInstallWorker(ctx context.Context, deadline time.Time, s BridgePrerequisiteApplyStatement,
	version string, worker bridgeDPKGWorkerArtifact, archive *os.File,
	confinedManifest *BridgeConfinedEffectManifest, depArchives []BoundedBridgePackageArchive,
	proc *syscall.SysProcAttr, requireNamespaces bool, permit func() bool) (bool, error) {
	executable, err := sealBridgeWitnessExecutable(worker)
	if err != nil {
		return false, err
	}
	defer executable.Close()
	var closureFile *os.File
	var closureSHA string
	if confinedManifest != nil || len(depArchives) > 0 {
		closureFile, closureSHA, err = sealBridgeWorkerClosureBundle(confinedManifest, depArchives)
		if err != nil {
			return false, err
		}
		defer closureFile.Close()
	}
	gateRead, gateWrite, err := os.Pipe()
	if err != nil {
		return false, err
	}
	defer gateRead.Close()
	defer gateWrite.Close()
	readyRead, readyWrite, err := os.Pipe()
	if err != nil {
		return false, err
	}
	defer readyRead.Close()
	defer readyWrite.Close()
	null, err := os.OpenFile("/dev/null", os.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return false, err
	}
	defer null.Close()
	if permit == nil || !permit() || ctx.Err() != nil || !time.Now().Before(deadline) {
		return false, ErrBridgePrerequisiteEvidence
	}
	args := []string{bridgeInstallArtifactName, bridgeInstallArtifactProtocol, s.AttemptSHA256, s.PlanSHA256, s.BeforeStatusSHA256, s.ArchiveSHA256, version}
	files := []*os.File{null, null, null, executable, archive, gateRead, readyWrite}
	if closureFile != nil {
		args = append(args, closureSHA)
		files = append(files, closureFile)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child, err := os.StartProcess("/proc/self/fd/3", args, &os.ProcAttr{Dir: "/", Env: []string{"LC_ALL=C", "LANG=C"},
		Files: files, Sys: proc})
	if err != nil {
		return false, err
	}
	_ = gateRead.Close()
	_ = readyWrite.Close()
	if !bridgeInstallReady(ctx, readyRead, deadline) ||
		(requireNamespaces && !bridgeVerifyInstallNamespaces(child, proc.Cloneflags)) ||
		!permit() || ctx.Err() != nil || !time.Now().Before(deadline) {
		_ = gateWrite.Close()
		_ = bridgeWaitInstallChild(ctx, child, false)
		return true, errBridgeInstallOwnerUnconfirmed
	}
	if n, err := gateWrite.Write([]byte{1}); err != nil || n != 1 || gateWrite.Close() != nil {
		_ = bridgeWaitInstallChild(ctx, child, false)
		return true, errBridgeInstallOwnerUnconfirmed
	}
	return true, bridgeWaitInstallChild(ctx, child, true)
}

func bridgeInstallReady(ctx context.Context, r *os.File, deadline time.Time) bool {
	// The reviewed PID1 closes its sole readiness writer after making its
	// namespace propagation private, mounting a fresh proc and before it
	// reads the sealed archive. EOF and exactly one byte are mandatory.
	if ctx.Err() != nil || r.SetReadDeadline(time.Now().Add(min(2*time.Second, time.Until(deadline)))) != nil {
		return false
	}
	stop := context.AfterFunc(ctx, func() { _ = r.SetReadDeadline(time.Now()) })
	defer stop()
	var raw [2]byte
	n, err := io.ReadFull(r, raw[:])
	return n == 1 && err == io.ErrUnexpectedEOF && raw[0] == 1 && ctx.Err() == nil && time.Now().Before(deadline)
}

func bridgeVerifyInstallNamespaces(child *os.Process, flags uintptr) bool {
	required := uintptr(unix.CLONE_NEWPID | unix.CLONE_NEWNET | unix.CLONE_NEWNS | unix.CLONE_NEWIPC | unix.CLONE_NEWUTS)
	if child == nil || flags&required != required {
		return false
	}
	var good bool
	err := child.WithHandle(func(fd uintptr) {
		if unix.PidfdSendSignal(int(fd), 0, nil, 0) != nil {
			return
		}
		base := "/proc/" + strconv.Itoa(child.Pid)
		for _, kind := range []string{"pid", "net", "mnt", "ipc", "uts"} {
			var parent, actual unix.Stat_t
			if unix.Stat("/proc/self/ns/"+kind, &parent) != nil ||
				unix.Stat(base+"/ns/"+kind, &actual) != nil ||
				(parent.Dev == actual.Dev && parent.Ino == actual.Ino) {
				return
			}
		}
		var childPID, procPID unix.Stat_t
		if unix.Stat(base+"/ns/pid", &childPID) != nil || unix.Stat(base+"/root/proc/1/ns/pid", &procPID) != nil ||
			childPID.Dev != procPID.Dev || childPID.Ino != procPID.Ino {
			return
		}
		mounts, err := os.Open(base + "/mountinfo")
		if err != nil {
			return
		}
		defer mounts.Close()
		const budget = 256 << 10
		raw, err := io.ReadAll(io.LimitReader(mounts, budget+1))
		if err != nil || len(raw) > budget || !bridgePrivateInstallMounts(string(raw)) {
			return
		}
		good = true
	})
	return err == nil && good
}

func bridgePrivateInstallMounts(raw string) bool {
	root, proc := false, false
	for _, line := range strings.Split(strings.TrimSuffix(raw, "\n"), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		fields, fs := strings.Fields(left), strings.Fields(right)
		if !ok || len(fields) < 6 || len(fs) < 3 {
			return false
		}
		for _, flag := range fields[6:] {
			if strings.HasPrefix(flag, "shared:") || strings.HasPrefix(flag, "master:") || strings.HasPrefix(flag, "propagate_from:") {
				return false
			}
		}
		root = root || fields[4] == "/"
		proc = proc || (fields[4] == "/proc" && fs[0] == "proc")
	}
	return root && proc
}

func bridgeWaitInstallChild(ctx context.Context, child *os.Process, authorized bool) error {
	if child == nil {
		return errBridgeInstallOwnerUnconfirmed
	}
	held := -1
	var dupErr error
	if err := child.WithHandle(func(fd uintptr) { held, dupErr = unix.FcntlInt(fd, unix.F_DUPFD_CLOEXEC, 0) }); err != nil || dupErr != nil || held < 0 {
		return errBridgeInstallOwnerUnconfirmed
	}
	defer unix.Close(held)
	if !authorized {
		_ = unix.PidfdSendSignal(held, unix.SIGKILL, nil, 0)
	}
	done := make(chan *os.ProcessState, 1)
	go func() {
		state, err := child.Wait()
		if err != nil {
			state = nil
		}
		done <- state
	}()
	select {
	case state := <-done:
		if state == nil || state.Pid() != child.Pid {
			return errBridgeInstallOwnerUnconfirmed
		}
		if !state.Success() || !authorized || ctx.Err() != nil {
			return ErrBridgePrerequisiteEvidence
		}
		return nil
	case <-ctx.Done():
		_ = unix.PidfdSendSignal(held, unix.SIGKILL, nil, 0)
		return errBridgeInstallOwnerUnconfirmed
	}
}
