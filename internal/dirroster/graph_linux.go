//go:build linux

// Package dirroster describes the closed, temporary process graph of a
// colocated dormant DIR renewal. It is not an arbitrary service allowlist.
// The caller must separately authenticate the reviewed graph and owner permit.
package dirroster

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

const Version = "post-terminal-roster-supplement/v1"

var ErrGraph = errors.New("held renewal process graph invalid")

type FilePin struct {
	Executable string `json:"executable"`
	SHA256     string `json:"sha256"`
}

type ProcessRole struct {
	Executable string `json:"executable"`
	Cgroup     string `json:"cgroup"`
	SHA256     string `json:"sha256"`
}

// Only these three main processes and three specifically constrained child
// programs can be admitted beyond the original, immutable roster.
type Role string

const (
	CollectorRole Role = "inventory-collector"
	ReaderRole    Role = "dormant-stock-reader"
	ApplierRole   Role = "native-renewal-applier"
	NsenterRole   Role = "reader-nsenter"
	IPRole        Role = "reader-ip"
	NFTRole       Role = "reader-nft"
)

type Graph struct {
	Version                    string      `json:"version"`
	PlanSHA256                 string      `json:"plan_sha256"`
	InstallationSHA256         string      `json:"installation_sha256"`
	LineageID                  string      `json:"lineage_id"`
	Host                       string      `json:"host"`
	BootID                     string      `json:"boot_id"`
	HostIdentitySHA256         string      `json:"host_identity_sha256"`
	PoolID                     string      `json:"pool_id"`
	HostReviewSHA256           string      `json:"host_review_sha256"`
	InventoryConfigSHA256      string      `json:"inventory_config_sha256"`
	EvidenceSHA256             string      `json:"evidence_sha256"`
	Reader                     ProcessRole `json:"reader"`
	Applier                    ProcessRole `json:"applier"`
	Collector                  ProcessRole `json:"collector"`
	ReaderRecipePath           string      `json:"reader_recipe_path"`
	ReaderRecipeSHA256         string      `json:"reader_recipe_sha256"`
	StockGeneration            string      `json:"stock_generation"`
	StockNetnsDevice           uint64      `json:"stock_netns_device"`
	StockNetnsInode            uint64      `json:"stock_netns_inode"`
	ApplierSourcePath          string      `json:"applier_source_path"`
	ApplierIdentityPath        string      `json:"applier_identity_path"`
	ApplierConfigPath          string      `json:"applier_config_path"`
	ApplierConfigSHA256        string      `json:"applier_config_sha256"`
	ApplierOriginalPlanPath    string      `json:"applier_original_plan_path"`
	ApplierWitnessPath         string      `json:"applier_witness_path"`
	ApplierAuthorizationPath   string      `json:"applier_authorization_path"`
	ApplierLedgerDevice        uint64      `json:"applier_ledger_device"`
	ApplierLedgerInode         uint64      `json:"applier_ledger_inode"`
	ApplierIdentityDevice      uint64      `json:"applier_identity_device"`
	ApplierIdentityInode       uint64      `json:"applier_identity_inode"`
	CollectorConfigPath        string      `json:"collector_config_path"`
	CollectorAuthorizationPath string      `json:"collector_authorization_path"`
	Nsenter                    FilePin     `json:"nsenter"`
	IP                         FilePin     `json:"ip"`
	NFT                        FilePin     `json:"nft"`
}

func digest(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != strings.Repeat("0", 64)
}
func UUID(s string) bool {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return false
	}
	flat := strings.ReplaceAll(s, "-", "")
	b, e := hex.DecodeString(flat)
	return e == nil && len(b) == 16 && hex.EncodeToString(b) == flat && flat != strings.Repeat("0", 32)
}
func absolute(p string) bool {
	return len(p) > 1 && len(p) <= 4096 && filepath.IsAbs(p) && filepath.Clean(p) == p && !strings.ContainsAny(p, "\x00\r\n\t\\")
}

var unit = regexp.MustCompile(`^/system\.slice/[A-Za-z0-9_.@:-]+\.service$`)

func (p ProcessRole) valid(name string) bool {
	return absolute(p.Executable) && filepath.Base(p.Executable) == name && digest(p.SHA256) && unit.MatchString(p.Cgroup)
}
func (g Graph) Validate() error {
	if g.Version != Version || g.Host == "" || len(g.Host) > 256 || strings.ContainsAny(g.Host, "/\x00\r\n") || !UUID(g.BootID) || !UUID(g.PoolID) {
		return ErrGraph
	}
	for _, d := range []string{g.PlanSHA256, g.InstallationSHA256, g.LineageID, g.HostIdentitySHA256, g.HostReviewSHA256, g.InventoryConfigSHA256, g.EvidenceSHA256, g.ReaderRecipeSHA256, g.StockGeneration, g.ApplierConfigSHA256} {
		if !digest(d) {
			return ErrGraph
		}
	}
	if !g.Reader.valid("capacity-managed-garm") || !g.Applier.valid("capacity-ledger") || !g.Collector.valid("capacity-dir-lane-birth") ||
		g.Reader.Cgroup == g.Applier.Cgroup || g.Reader.Cgroup == g.Collector.Cgroup || g.Applier.Cgroup == g.Collector.Cgroup ||
		g.StockNetnsDevice == 0 || g.StockNetnsInode == 0 || g.ApplierLedgerDevice == 0 || g.ApplierLedgerInode == 0 || g.ApplierIdentityDevice == 0 || g.ApplierIdentityInode == 0 ||
		g.ApplierLedgerDevice == g.ApplierIdentityDevice && g.ApplierLedgerInode == g.ApplierIdentityInode {
		return ErrGraph
	}
	paths := []string{g.ReaderRecipePath, g.ApplierSourcePath, g.ApplierIdentityPath, g.ApplierConfigPath, g.ApplierOriginalPlanPath, g.ApplierWitnessPath, g.CollectorConfigPath, g.CollectorAuthorizationPath}
	for i, p := range paths {
		if !absolute(p) || slices.Contains(paths[:i], p) {
			return ErrGraph
		}
	}
	if !absolute(g.ApplierAuthorizationPath) || (g.ApplierAuthorizationPath != g.CollectorAuthorizationPath && slices.Contains(paths, g.ApplierAuthorizationPath)) {
		return ErrGraph
	}
	if g.Nsenter.Executable != "/usr/bin/nsenter" || (g.IP.Executable != "/usr/bin/ip" && g.IP.Executable != "/usr/sbin/ip") || g.NFT.Executable != "/usr/sbin/nft" ||
		!digest(g.Nsenter.SHA256) || !digest(g.IP.SHA256) || !digest(g.NFT.SHA256) {
		return ErrGraph
	}
	return nil
}
func (g Graph) Digest() string {
	if g.Validate() != nil {
		return ""
	}
	raw, e := json.Marshal(g)
	if e != nil {
		return ""
	}
	h := sha256.Sum256(append([]byte("garm-post-terminal-roster-supplement/v1\x00"), raw...))
	return hex.EncodeToString(h[:])
}

// Classify returns the only allowed exact new tuple in the reserved process
// groups. Reserved is true even for unknown processes in one of those groups,
// so callers must never fall back to the historic allowlist for that process.
func (g Graph) Classify(cgroup, executable string) (role Role, sha string, reserved bool) {
	switch cgroup {
	case g.Collector.Cgroup:
		if executable == g.Collector.Executable {
			return CollectorRole, g.Collector.SHA256, true
		}
	case g.Applier.Cgroup:
		if executable == g.Applier.Executable {
			return ApplierRole, g.Applier.SHA256, true
		}
	case g.Reader.Cgroup:
		switch executable {
		case g.Reader.Executable:
			return ReaderRole, g.Reader.SHA256, true
		case g.Nsenter.Executable:
			return NsenterRole, g.Nsenter.SHA256, true
		case g.IP.Executable:
			return IPRole, g.IP.SHA256, true
		case g.NFT.Executable:
			return NFTRole, g.NFT.SHA256, true
		}
	default:
		if strings.HasPrefix(cgroup, g.Collector.Cgroup+"/") || strings.HasPrefix(cgroup, g.Reader.Cgroup+"/") || strings.HasPrefix(cgroup, g.Applier.Cgroup+"/") {
			return "", "", true
		}
		return "", "", false
	}
	return "", "", true
}

func (g Graph) MainArgs(role Role) []string {
	switch role {
	case CollectorRole:
		return []string{g.Collector.Executable, "inventory-recovery", g.CollectorConfigPath, g.CollectorAuthorizationPath}
	case ReaderRole:
		return []string{g.Reader.Executable, "serve-post-terminal-dormant-reader", g.ReaderRecipePath}
	case ApplierRole:
		return []string{g.Applier.Executable, "dir-renewal", "--mode", "post-terminal-continuation-apply", "--source", g.ApplierSourcePath, "--identity-file", g.ApplierIdentityPath, "--config", g.ApplierConfigPath, "--original-plan", g.ApplierOriginalPlanPath, "--witness", g.ApplierWitnessPath, "--recovery-authorization", g.ApplierAuthorizationPath}
	default:
		return nil
	}
}
func (g Graph) HelperArgs(role Role) [][]string {
	ip := []string{g.IP.Executable, "-j", "-4", "address", "show"}
	nft := []string{g.NFT.Executable, "-j", "-n", "-y", "-s", "list", "ruleset"}
	switch role {
	case IPRole:
		return [][]string{ip}
	case NFTRole:
		return [][]string{nft}
	case NsenterRole:
		return [][]string{
			append([]string{g.Nsenter.Executable, "--net=/proc/self/fd/3", "--"}, ip...),
			append([]string{g.Nsenter.Executable, "--net=/proc/self/fd/3", "--"}, nft...),
		}
	default:
		return nil
	}
}
func (g Graph) MatchArgs(role Role, args []string) bool {
	if main := g.MainArgs(role); main != nil {
		return slices.Equal(main, args)
	}
	for _, want := range g.HelperArgs(role) {
		if slices.Equal(want, args) {
			return true
		}
	}
	return false
}
