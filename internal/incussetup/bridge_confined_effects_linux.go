//go:build linux

package incussetup

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	BridgeConfinedEffectsSchema    = "garm-bridge-confined-effects/v1"
	bridgeConfinedManifestMaxBytes = 64 << 10
)

// BridgeConfinedEffectManifest is an immutable, commissioning-owned policy
// binding exact package maintainer-script SHA-256 digests and exact installed
// trigger-handler versions/tools to audited native Go operations. No shell,
// apt, dpkg, or unpinned helper is ever invoked.
type BridgeConfinedEffectManifest struct {
	Schema   string                        `json:"schema"`
	Scripts  []BridgeConfinedScriptPolicy  `json:"scripts,omitempty"`
	Triggers []BridgeConfinedTriggerPolicy `json:"triggers,omitempty"`
}

type BridgeConfinedScriptPolicy struct {
	Package      string                       `json:"package"`
	Version      string                       `json:"version"`
	ScriptName   string                       `json:"script_name"` // e.g. "postinst"
	ScriptSHA256 string                       `json:"script_sha256"`
	Actions      []BridgeConfinedScriptAction `json:"actions"`
}

type BridgeConfinedScriptAction struct {
	Kind         string `json:"kind"` // "ensure_system_account", "ensure_directory", "no_op_verified"
	Username     string `json:"username,omitempty"`
	GroupName    string `json:"group_name,omitempty"`
	HomeDir      string `json:"home_dir,omitempty"`
	Shell        string `json:"shell,omitempty"`
	MinSystemUID int    `json:"min_system_uid,omitempty"`
	MaxSystemUID int    `json:"max_system_uid,omitempty"`
	Path         string `json:"path,omitempty"`
	Mode         string `json:"mode,omitempty"`
}

type BridgeConfinedTriggerPolicy struct {
	Kind         string   `json:"kind"` // "file_interest" or "explicit"
	Trigger      string   `json:"trigger"`
	OwnerPackage string   `json:"owner_package,omitempty"`
	OwnerVersion string   `json:"owner_version,omitempty"`
	ToolPath     string   `json:"tool_path"`
	ToolSHA256   string   `json:"tool_sha256"`
	Args         []string `json:"args,omitempty"`
}

var (
	confinedUnixNameRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	confinedArgSafeRe  = regexp.MustCompile(`^[A-Za-z0-9._:=+-]{1,128}$`)
)

func DecodeBridgeConfinedEffectManifest(raw []byte, expectedSHA string) (*BridgeConfinedEffectManifest, error) {
	if len(raw) == 0 || len(raw) > 64<<10 || !bridgeCanonicalSHA256(expectedSHA) || bridgeWitnessDigest(raw) != expectedSHA {
		return nil, ErrBridgePrerequisiteEvidence
	}
	var m BridgeConfinedEffectManifest
	if err := json.Unmarshal(raw, &m); err != nil || !m.Valid() {
		return nil, ErrBridgePrerequisiteEvidence
	}
	return &m, nil
}

func (m *BridgeConfinedEffectManifest) Valid() bool {
	if m == nil || m.Schema != BridgeConfinedEffectsSchema || len(m.Scripts) > 16 || len(m.Triggers) > 16 {
		return false
	}
	seenScripts := map[string]bool{}
	for _, s := range m.Scripts {
		if !bridgePackageNamePattern.MatchString(s.Package) || !bridgeDebianVersion(s.Version) ||
			!bridgeDebMaintainerScripts[s.ScriptName] || !bridgeCanonicalSHA256(s.ScriptSHA256) ||
			len(s.Actions) == 0 || len(s.Actions) > 8 {
			return false
		}
		key := s.Package + "\x00" + s.Version + "\x00" + s.ScriptName
		if seenScripts[key] {
			return false
		}
		seenScripts[key] = true
		for _, a := range s.Actions {
			if !a.valid() {
				return false
			}
		}
	}
	seenTriggers := map[string]bool{}
	for _, tr := range m.Triggers {
		if (tr.Kind != "file_interest" && tr.Kind != "explicit") || strings.TrimSpace(tr.Trigger) == "" ||
			len(tr.Trigger) > 256 || !filepath.IsAbs(tr.ToolPath) || filepath.Clean(tr.ToolPath) != tr.ToolPath ||
			!bridgeCanonicalSHA256(tr.ToolSHA256) || len(tr.Args) > 8 {
			return false
		}
		if tr.Kind == "file_interest" {
			if !strings.HasPrefix(tr.Trigger, "/") || path.Clean(tr.Trigger) != tr.Trigger ||
				!bridgePackageNamePattern.MatchString(tr.OwnerPackage) || !bridgeDebianVersion(tr.OwnerVersion) {
				return false
			}
		}
		for _, arg := range tr.Args {
			if !confinedArgSafeRe.MatchString(arg) {
				return false
			}
		}
		key := tr.Kind + "\x00" + tr.Trigger + "\x00" + tr.OwnerPackage
		if seenTriggers[key] {
			return false
		}
		seenTriggers[key] = true
	}
	return true
}

func (a BridgeConfinedScriptAction) valid() bool {
	switch a.Kind {
	case "ensure_system_account":
		minUID, maxUID := a.uidRange()
		return confinedUnixNameRe.MatchString(a.Username) &&
			a.Username != "root" &&
			confinedUnixNameRe.MatchString(a.GroupName) &&
			filepath.IsAbs(a.HomeDir) && filepath.Clean(a.HomeDir) == a.HomeDir &&
			(a.Shell == "/usr/sbin/nologin" || a.Shell == "/bin/false") &&
			minUID >= 100 && maxUID <= 999 && minUID <= maxUID
	case "ensure_directory":
		modeVal, err := strconv.ParseUint(a.Mode, 8, 32)
		if err != nil || modeVal == 0 || modeVal&0o7022 != 0 {
			return false
		}
		clean := filepath.Clean(a.Path)
		return filepath.IsAbs(a.Path) && clean == a.Path &&
			(strings.HasPrefix(clean, "/var/lib/") || strings.HasPrefix(clean, "/run/"))
	case "no_op_verified":
		return true
	default:
		return false
	}
}

func (a BridgeConfinedScriptAction) uidRange() (int, int) {
	minUID := a.MinSystemUID
	if minUID == 0 {
		minUID = 100
	}
	maxUID := a.MaxSystemUID
	if maxUID == 0 {
		maxUID = 999
	}
	return minUID, maxUID
}

func (m *BridgeConfinedEffectManifest) matchScript(pkg, version, name, sha string) (BridgeConfinedScriptPolicy, bool) {
	if m == nil {
		return BridgeConfinedScriptPolicy{}, false
	}
	for _, s := range m.Scripts {
		if s.Package == pkg && s.Version == version && s.ScriptName == name && s.ScriptSHA256 == sha {
			return s, true
		}
	}
	return BridgeConfinedScriptPolicy{}, false
}

func (m *BridgeConfinedEffectManifest) matchTrigger(tr BridgeEffectTrigger, installed map[string]installedPkgRecord) (BridgeConfinedTriggerPolicy, bool) {
	if m == nil {
		return BridgeConfinedTriggerPolicy{}, false
	}
	for _, p := range m.Triggers {
		if p.Kind != tr.Kind || p.Trigger != tr.Trigger {
			continue
		}
		if tr.Kind == "file_interest" {
			// Normalize optional /noawait or :arch suffix on dpkg/triggers/File owner.
			ownerPkg := tr.Owner
			if base, _, ok := strings.Cut(ownerPkg, "/"); ok {
				ownerPkg = base
			}
			if base, _, ok := strings.Cut(ownerPkg, ":"); ok {
				ownerPkg = base
			}
			if p.OwnerPackage != ownerPkg {
				continue
			}
			if installed != nil {
				rec, ok := installed[ownerPkg]
				if !ok || !rec.installed || rec.version != p.OwnerVersion {
					continue
				}
			}
		}
		return p, true
	}
	return BridgeConfinedTriggerPolicy{}, false
}

// executeConfinedScriptAction runs a single manifest-pinned declarative script
// action natively in Go (zero shell/adduser/perl) inside rootFS.
func executeConfinedScriptAction(rootFS string, ownerUID uint32, action BridgeConfinedScriptAction) error {
	if !action.valid() {
		return ErrBridgePrerequisiteEvidence
	}
	switch action.Kind {
	case "no_op_verified":
		return nil
	case "ensure_directory":
		rel := strings.TrimPrefix(action.Path, "/")
		dest := filepath.Join(rootFS, filepath.FromSlash(rel))
		modeVal, err := strconv.ParseUint(action.Mode, 8, 32)
		if err != nil {
			return ErrBridgePrerequisiteEvidence
		}
		if info, err := os.Lstat(dest); err == nil {
			if info.Mode()&os.ModeSymlink != 0 || !info.IsDir() {
				return ErrBridgePrerequisiteEvidence
			}
			return nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.MkdirAll(dest, os.FileMode(modeVal)); err != nil {
			return err
		}
		return syncDir(filepath.Dir(dest))
	case "ensure_system_account":
		return ensureConfinedSystemAccount(rootFS, ownerUID, action)
	default:
		return ErrBridgePrerequisiteEvidence
	}
}

// ensureConfinedSystemAccount acquires /etc/.pwd.lock (matching shadow-utils
// lckpwdf), verifies /etc/group has GroupName, preserves an already-present
// compatible system account, or atomically adds a locked system account in
// [MinSystemUID, MaxSystemUID] without invoking adduser, perl, or a shell.
func ensureConfinedSystemAccount(rootFS string, ownerUID uint32, action BridgeConfinedScriptAction) error {
	etcDir := filepath.Join(rootFS, "etc")
	etcFD, err := unix.Openat2(unix.AT_FDCWD, etcDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return err
	}
	defer unix.Close(etcFD)

	lockFD, err := unix.Openat(etcFD, ".pwd.lock", unix.O_RDWR|unix.O_CREAT|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return err
	}
	lockFile := os.NewFile(uintptr(lockFD), ".pwd.lock")
	defer lockFile.Close()
	if err := setBridgeDPKGWorkerLock(lockFile, true); err != nil {
		return err
	}
	defer func() { _ = setBridgeDPKGWorkerLock(lockFile, false) }()

	groupRaw, err := readOptionalDPKGFile(etcDir, "group", 4<<20, true)
	if err != nil {
		return err
	}
	gid, foundGroup := lookupUnixGroupGID(groupRaw, action.GroupName)
	if !foundGroup {
		return fmt.Errorf("required system group %q not found in /etc/group", action.GroupName)
	}

	passwdRaw, err := readOptionalDPKGFile(etcDir, "passwd", 4<<20, true)
	if err != nil {
		return err
	}
	minUID, maxUID := action.uidRange()
	usedUIDs := map[int]bool{}
	for _, line := range strings.Split(string(passwdRaw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) != 7 {
			return ErrBridgePrerequisiteEvidence
		}
		uid, err := strconv.Atoi(fields[2])
		if err != nil || uid < 0 {
			return ErrBridgePrerequisiteEvidence
		}
		usedUIDs[uid] = true
		if fields[0] == action.Username {
			existingGID, err := strconv.Atoi(fields[3])
			if err != nil || uid < minUID || uid > maxUID || existingGID != gid ||
				fields[5] != action.HomeDir || (fields[6] != "/usr/sbin/nologin" && fields[6] != "/bin/false") {
				return fmt.Errorf("existing account %q conflicts with confined system account policy", action.Username)
			}
			// Compatible system account already exists: preserve untouched.
			return nil
		}
	}

	// Pick highest unused UID in [minUID, maxUID] (matches Debian adduser --system convention).
	chosenUID := -1
	for cand := maxUID; cand >= minUID; cand-- {
		if !usedUIDs[cand] {
			chosenUID = cand
			break
		}
	}
	if chosenUID < 0 {
		return errors.New("no available system UID in configured range")
	}

	// Ensure /etc/shadow has no conflicting entry and prepare locked shadow row.
	shadowPath := filepath.Join(etcDir, "shadow")
	shadowRaw, shadowErr := os.ReadFile(shadowPath)
	hasShadow := shadowErr == nil
	if shadowErr != nil && !errors.Is(shadowErr, os.ErrNotExist) {
		return shadowErr
	}
	if hasShadow {
		for _, line := range strings.Split(string(shadowRaw), "\n") {
			if strings.HasPrefix(line, action.Username+":") {
				return fmt.Errorf("orphaned shadow entry for %q without passwd entry", action.Username)
			}
		}
	}

	var nextPasswd bytes.Buffer
	trimmed := bytes.TrimRight(passwdRaw, "\n")
	if len(trimmed) > 0 {
		nextPasswd.Write(trimmed)
		nextPasswd.WriteByte('\n')
	}
	fmt.Fprintf(&nextPasswd, "%s:x:%d:%d:%s:%s:%s\n",
		action.Username, chosenUID, gid, action.Username, action.HomeDir, action.Shell)
	if err := atomicWriteFile(filepath.Join(etcDir, "passwd"), nextPasswd.Bytes(), 0644); err != nil {
		return err
	}

	if hasShadow {
		var nextShadow bytes.Buffer
		trimmedShadow := bytes.TrimRight(shadowRaw, "\n")
		if len(trimmedShadow) > 0 {
			nextShadow.Write(trimmedShadow)
			nextShadow.WriteByte('\n')
		}
		// Locked password '!', never login-capable.
		fmt.Fprintf(&nextShadow, "%s:!:19000:0:99999:7:::\n", action.Username)
		if err := atomicWriteFile(shadowPath, nextShadow.Bytes(), 0640); err != nil {
			return err
		}
	}
	_ = ownerUID
	return nil
}

func lookupUnixGroupGID(groupRaw []byte, name string) (int, bool) {
	for _, line := range strings.Split(string(groupRaw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Split(line, ":")
		if len(fields) >= 3 && fields[0] == name {
			gid, err := strconv.Atoi(fields[2])
			if err == nil && gid >= 0 {
				return gid, true
			}
		}
	}
	return 0, false
}

// verifyAndExecutePinnedTriggerTool opens the pinned tool inside rootFS without
// following symlinks, checks owner/mode/SHA-256 on the open fd, and executes
// THAT EXACT descriptor directly via /proc/self/fd/<fd> with fixed env and args.
func verifyAndExecutePinnedTriggerTool(ctx context.Context, rootFS string, ownerUID uint32, policy BridgeConfinedTriggerPolicy) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrBridgePrerequisiteEvidence
	}
	rel := strings.TrimPrefix(policy.ToolPath, "/")
	fullPath := filepath.Join(rootFS, filepath.FromSlash(rel))
	fd, err := unix.Openat2(unix.AT_FDCWD, fullPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "pinned-trigger-tool")
	defer file.Close()

	var before, after unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Mode&unix.S_IFMT != unix.S_IFREG ||
		before.Nlink != 1 || (before.Uid != 0 && before.Uid != ownerUID) ||
		before.Mode&0o022 != 0 || before.Mode&0o100 == 0 || before.Size <= 0 || before.Size > 64<<20 {
		return ErrBridgePrerequisiteEvidence
	}
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(file, before.Size+1))
	if err != nil || n != before.Size || hex.EncodeToString(h.Sum(nil)) != policy.ToolSHA256 {
		return ErrBridgePrerequisiteEvidence
	}
	if unix.Fstat(fd, &after) != nil || before.Dev != after.Dev || before.Ino != after.Ino ||
		before.Size != after.Size || before.Mtim != after.Mtim || before.Ctim != after.Ctim {
		return ErrBridgePrerequisiteEvidence
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}

	// Pass the verified descriptor as ExtraFiles[0] (fd 3 in child) and execute
	// /proc/self/fd/3 directly so no path reopen race can swap the binary.
	scope, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(scope, "/proc/self/fd/3", policy.Args...)
	cmd.ExtraFiles = []*os.File{file}
	cmd.Dir = rootFS
	cmd.Env = []string{"LC_ALL=C", "LANG=C", "PATH=/usr/bin:/bin"}
	cmd.Stdin = nil
	var outBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("pinned trigger tool %s failed: %w", policy.ToolPath, err)
	}
	return nil
}
