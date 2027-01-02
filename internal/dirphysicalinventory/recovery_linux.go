//go:build linux

package dirphysicalinventory

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"golang.org/x/sys/unix"
)

type recoveryProcess struct {
	Role                dirroster.Role `json:"role"`
	PID                 int            `json:"pid"`
	ParentPID           int            `json:"parent_pid"`
	Start               string         `json:"start"`
	Cgroup              string         `json:"cgroup"`
	Executable          string         `json:"executable"`
	ExecutableSHA256    string         `json:"executable_sha256"`
	ExecutableDevice    uint64         `json:"executable_device"`
	ExecutableInode     uint64         `json:"executable_inode"`
	ArgsSHA256          string         `json:"args_sha256"`
	AuthorizationSHA256 string         `json:"authorization_sha256,omitempty"`
	PIDNamespace        string         `json:"pid_namespace"`
	MountNamespace      string         `json:"mount_namespace"`
	NetnsDevice         uint64         `json:"netns_device"`
	NetnsInode          uint64         `json:"netns_inode"`
}

type recoveryScan struct {
	graph   dirroster.Graph
	main    map[dirroster.Role]recoveryProcess
	helpers map[int]recoveryProcess
}

func newRecoveryScan(g dirroster.Graph) *recoveryScan {
	return &recoveryScan{graph: g, main: map[dirroster.Role]recoveryProcess{}, helpers: map[int]recoveryProcess{}}
}

func hashRecovery(b []byte) string { v := sha256.Sum256(b); return hex.EncodeToString(v[:]) }
func procArgs(base string) ([]string, []byte, error) {
	raw, e := bounded(base+"/cmdline", 64<<10)
	if e != nil || len(raw) < 2 || raw[len(raw)-1] != 0 {
		return nil, nil, held
	}
	split := bytes.Split(raw[:len(raw)-1], []byte{0})
	args := make([]string, len(split))
	for i, s := range split {
		if len(s) == 0 {
			return nil, nil, held
		}
		args[i] = string(s)
	}
	return args, raw, nil
}
func nsIdentity(path string) (uint64, uint64, error) {
	var st unix.Stat_t
	if unix.Stat(path, &st) != nil || st.Ino == 0 {
		return 0, 0, held
	}
	return uint64(st.Dev), st.Ino, nil
}
func sameStockNamespace(g dirroster.Graph, d, i uint64) bool {
	return d == g.StockNetnsDevice && i == g.StockNetnsInode
}

// OpenRoot deliberately resolves the authenticated proc task's root mount
// view, not the observer's lexical path. Every descendant is non-symlink.
// A private idmapped bind must expose the exact original objects, not a
// replacement file with the same name or a symlink to another namespace.
func rootFile(root *os.Root, p string) (os.FileInfo, error) {
	rel := strings.TrimPrefix(p, "/")
	if rel == p || rel == "" || filepath.Clean(rel) != rel {
		return nil, held
	}
	pieces := strings.Split(rel, "/")
	var info os.FileInfo
	for i := range pieces {
		sub := strings.Join(pieces[:i+1], "/")
		var err error
		info, err = root.Lstat(sub)
		if err != nil || info.Mode()&os.ModeSymlink != 0 || i < len(pieces)-1 && !info.IsDir() {
			return nil, held
		}
	}
	if !info.Mode().IsRegular() {
		return nil, held
	}
	return info, nil
}
func privateObject(root *os.Root, p string, dev, ino uint64) error {
	info, e := rootFile(root, p)
	if e != nil {
		return e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm() != 0600 || uint64(st.Dev) != dev || st.Ino != ino {
		return held
	}
	f, e := root.OpenFile(p[1:], os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return held
	}
	defer f.Close()
	current, e := f.Stat()
	if e != nil || !os.SameFile(info, current) {
		return held
	}
	return nil
}
func privateJSONHash(root *os.Root, p, want string, max int64) ([]byte, error) {
	info, e := rootFile(root, p)
	if e != nil {
		return nil, e
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 || info.Mode().Perm()&0077 != 0 || info.Size() <= 0 || info.Size() > max {
		return nil, held
	}
	f, e := root.OpenFile(p[1:], os.O_RDONLY|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, held
	}
	defer f.Close()
	i, e := f.Stat()
	if e != nil || !os.SameFile(i, info) {
		return nil, held
	}
	raw, e := io.ReadAll(io.LimitReader(f, max+1))
	if e != nil || int64(len(raw)) > max || want != "" && hashRecovery(raw) != want {
		return nil, held
	}
	return raw, nil
}
func (s *recoveryScan) localFiles(role dirroster.Role, base string) (string, error) {
	if role != dirroster.ReaderRole && role != dirroster.CollectorRole && role != dirroster.ApplierRole {
		return "", nil
	}
	root, e := os.OpenRoot(base + "/root")
	if e != nil {
		return "", held
	}
	defer root.Close()
	g := s.graph
	switch role {
	case dirroster.ReaderRole:
		raw, e := privateJSONHash(root, g.ReaderRecipePath, g.ReaderRecipeSHA256, 4<<20)
		var doc struct {
			Expected string `json:"expected_generation"`
		}
		if e != nil || json.Unmarshal(raw, &doc) != nil || doc.Expected != g.StockGeneration {
			return "", held
		}
	case dirroster.CollectorRole:
		if _, e = privateJSONHash(root, g.CollectorConfigPath, g.InventoryConfigSHA256, 1<<20); e != nil {
			return "", e
		}
		raw, e := privateJSONHash(root, g.CollectorAuthorizationPath, "", 4<<20)
		if e != nil {
			return "", e
		}
		return hashRecovery(raw), nil
	case dirroster.ApplierRole:
		if privateObject(root, g.ApplierSourcePath, g.ApplierLedgerDevice, g.ApplierLedgerInode) != nil || privateObject(root, g.ApplierIdentityPath, g.ApplierIdentityDevice, g.ApplierIdentityInode) != nil {
			return "", held
		}
		if _, e = privateJSONHash(root, g.ApplierConfigPath, g.ApplierConfigSHA256, 4<<20); e != nil {
			return "", e
		}
		raw, e := privateJSONHash(root, g.ApplierAuthorizationPath, "", 4<<20)
		if e != nil {
			return "", e
		}
		return hashRecovery(raw), nil
	}
	return "", nil
}

// Observe a process whose executable has already been authenticated by the
// regular root-owned inode/hash census. Re-read exec identity and arguments
// after checking all role-specific semantics, including fd3 for the nsenter
// phase and the stock namespace after the exec to the fixed read-only tool.
func (s *recoveryScan) observe(base string, id int, role dirroster.Role, sha, group, path, pidNS, start, parent string, uid uint32, exeInfo os.FileInfo) error {
	if uid != 0 || role == "" {
		return held
	}
	st, ok := exeInfo.Sys().(*syscall.Stat_t)
	pp, e := strconv.Atoi(parent)
	if !ok || e != nil || pp <= 0 {
		return held
	}
	args, raw, e := procArgs(base)
	if e != nil || !s.graph.MatchArgs(role, args) {
		if current, ce := os.Readlink(base + "/exe"); ce == nil && current != path {
			return errProcessSetChanged
		}
		return held
	}
	hostPID, e := os.Readlink("/proc/1/ns/pid")
	hostMount, em := os.Readlink("/proc/1/ns/mnt")
	mnt, me := os.Readlink(base + "/ns/mnt")
	nd, ni, ne := nsIdentity(base + "/ns/net")
	if e != nil || em != nil || me != nil || ne != nil || pidNS != hostPID {
		return held
	}
	g := s.graph
	switch role {
	case dirroster.CollectorRole, dirroster.ReaderRole:
		if mnt != hostMount {
			return held
		}
		if role == dirroster.CollectorRole && id != os.Getpid() {
			return held
		}
		hd, hi, he := nsIdentity("/proc/1/ns/net")
		if he != nil || nd != hd || ni != hi {
			return held
		}
	case dirroster.ApplierRole:
		// Physical proof is from the same host PID namespace. Its mount view
		// must expose the reviewed idmapped original ledger and identity.
		if mnt == hostMount {
			return held
		}
		hd, hi, he := nsIdentity("/proc/1/ns/net")
		if he != nil || nd != hd || ni != hi {
			return held
		}
	case dirroster.NsenterRole:
		link, le := os.Readlink(base + "/fd/3")
		fd, fi, fe := nsIdentity(base + "/fd/3")
		if le != nil || fe != nil || !strings.HasPrefix(link, "net:[") || !sameStockNamespace(g, fd, fi) {
			return errProcessSetChanged
		}
		hd, hi, he := nsIdentity("/proc/1/ns/net")
		if he != nil || !(nd == hd && ni == hi || sameStockNamespace(g, nd, ni)) {
			return held
		}
		if mnt != hostMount {
			return held
		}
	case dirroster.IPRole, dirroster.NFTRole:
		if !sameStockNamespace(g, nd, ni) || mnt != hostMount {
			return held
		}
	default:
		return held
	}
	auth, e := s.localFiles(role, base)
	if e != nil {
		return e
	}
	// Detect a real exec or phase change in the same PID, rather than treating
	// a matching pidfd alone as proof of the same executable and command.
	again, e := os.Stat(base + "/exe")
	later, e2 := os.Readlink(base + "/exe")
	_, raw2, e3 := procArgs(base)
	cg, e4 := bounded(base+"/cgroup", 4096)
	nd2, ni2, e5 := nsIdentity(base + "/ns/net")
	mm, e6 := os.Readlink(base + "/ns/mnt")
	pn, e7 := os.Readlink(base + "/ns/pid")
	stat, e8 := bounded(base+"/stat", 8192)
	ix := bytes.LastIndexByte(stat, ')')
	if e != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || e6 != nil || e7 != nil || e8 != nil || ix < 1 || !os.SameFile(exeInfo, again) || later != path || !bytes.Equal(raw, raw2) || string(cg) != "0::"+group+"\n" || nd2 != nd || ni2 != ni || mm != mnt || pn != pidNS {
		return errProcessSetChanged
	}
	againStat, ok := again.Sys().(*syscall.Stat_t)
	if !ok || againStat.Mode != st.Mode || againStat.Size != st.Size || againStat.Ctim != st.Ctim || againStat.Mtim != st.Mtim {
		return errProcessSetChanged
	}
	if role == dirroster.NsenterRole {
		fd, fi, e := nsIdentity(base + "/fd/3")
		if e != nil || !sameStockNamespace(g, fd, fi) {
			return errProcessSetChanged
		}
	}
	fields := strings.Fields(string(stat[ix+1:]))
	if len(fields) < 20 || fields[19] != start || fields[1] != parent {
		return errProcessSetChanged
	}
	point := recoveryProcess{role, id, pp, start, group, path, sha, uint64(st.Dev), st.Ino, hashRecovery(raw), auth, pidNS, mnt, nd, ni}
	switch role {
	case dirroster.CollectorRole, dirroster.ReaderRole, dirroster.ApplierRole:
		if _, dup := s.main[role]; dup {
			return held
		}
		s.main[role] = point
	default:
		if _, dup := s.helpers[id]; dup {
			return held
		}
		s.helpers[id] = point
	}
	return nil
}
func (s *recoveryScan) finish() error {
	if len(s.main) != 3 || s.main[dirroster.CollectorRole].PID != os.Getpid() {
		return held
	}
	reader := s.main[dirroster.ReaderRole]
	if reader.PID <= 1 || s.main[dirroster.ApplierRole].PID <= 1 || s.main[dirroster.CollectorRole].AuthorizationSHA256 == "" || s.main[dirroster.CollectorRole].AuthorizationSHA256 != s.main[dirroster.ApplierRole].AuthorizationSHA256 {
		return held
	}
	start, e := strconv.ParseUint(reader.Start, 10, 64)
	if e != nil {
		return held
	}
	for _, h := range s.helpers {
		child, e := strconv.ParseUint(h.Start, 10, 64)
		if e != nil || h.ParentPID != reader.PID || child < start || h.PIDNamespace != reader.PIDNamespace {
			return held
		}
	}
	return nil
}
func (s *recoveryScan) observations() []recoveryProcess {
	points := make([]recoveryProcess, 0, len(s.main)+len(s.helpers))
	for _, p := range s.main {
		points = append(points, p)
	}
	for _, p := range s.helpers {
		points = append(points, p)
	}
	slices.SortFunc(points, func(a, b recoveryProcess) int {
		if a.Role < b.Role {
			return -1
		}
		if a.Role > b.Role {
			return 1
		}
		return a.PID - b.PID
	})
	return points
}
func recoveryEvidence(before, after *recoveryScan) string {
	if before == nil || after == nil || before.finish() != nil || after.finish() != nil || before.graph.Digest() == "" || before.graph.Digest() != after.graph.Digest() {
		return ""
	}
	for _, role := range []dirroster.Role{dirroster.CollectorRole, dirroster.ReaderRole, dirroster.ApplierRole} {
		if before.main[role] != after.main[role] {
			return ""
		}
	}
	raw, e := json.Marshal(struct {
		Graph  string            `json:"graph_sha256"`
		Before []recoveryProcess `json:"before"`
		After  []recoveryProcess `json:"after"`
	}{before.graph.Digest(), before.observations(), after.observations()})
	if e != nil {
		return ""
	}
	return hashRecovery(append([]byte("garm-post-terminal-live-process-roster/v1\x00"), raw...))
}
