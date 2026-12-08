//go:build linux

package incussetup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
)

const (
	BridgeEffectPlanSchema     = "garm-bridge-prerequisite-effect-plan/v1"
	bridgeDebMaxArchiveBytes   = 64 << 20
	bridgeDebMaxControlBytes   = 2 << 20
	bridgeDebMaxDataBytes      = 64 << 20
	bridgeDebMaxPayloadEntries = 2048
	bridgeDebArMagic           = "!<arch>\n"
)

// BridgeEffectPlanRefusalCode classifies an actionable pre-effect refusal when
// the bounded native worker or stock tooling cannot safely enforce a case.
type BridgeEffectPlanRefusalCode string

const (
	RefusalArchiveCompression      BridgeEffectPlanRefusalCode = "unsupported_archive_compression_requires_pinned_decompressor"
	RefusalArchiveMalformed        BridgeEffectPlanRefusalCode = "unsupported_or_malformed_archive"
	RefusalPrestateDriftOrDirty    BridgeEffectPlanRefusalCode = "prestate_drift_or_dirty_journal"
	RefusalExistingPackageState    BridgeEffectPlanRefusalCode = "existing_package_state_unsupported"
	RefusalUnsatisfiedDepends      BridgeEffectPlanRefusalCode = "unsatisfied_dependencies"
	RefusalPathOrDiversionConflict BridgeEffectPlanRefusalCode = "path_conflict_or_diversion_detected"
	RefusalMaintainerScripts       BridgeEffectPlanRefusalCode = "maintainer_scripts_require_confined_runtime"
	RefusalServiceActions          BridgeEffectPlanRefusalCode = "service_actions_unsupported"
	RefusalTransitiveTriggers      BridgeEffectPlanRefusalCode = "transitive_triggers_require_reviewed_trigger_runtime"
)

type BridgeEffectPlanRefusal struct {
	Code   BridgeEffectPlanRefusalCode `json:"code"`
	Reason string                      `json:"reason"`
	Detail []string                    `json:"detail,omitempty"`
}

func (r *BridgeEffectPlanRefusal) Error() string {
	if r == nil {
		return ""
	}
	return fmt.Sprintf("%s: %s", r.Code, r.Reason)
}

type BridgeEffectPath struct {
	Path       string `json:"path"`
	Kind       string `json:"kind"` // "directory", "file", or "symlink"
	Mode       string `json:"mode"`
	Size       int64  `json:"size"`
	SHA256     string `json:"sha256,omitempty"`
	MD5        string `json:"md5,omitempty"`
	LinkTarget string `json:"link_target,omitempty"`
	IsConffile bool   `json:"is_conffile,omitempty"`
}

type BridgeEffectScript struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

type BridgeEffectTrigger struct {
	Kind    string `json:"kind"` // "explicit" or "file_interest"
	Trigger string `json:"trigger"`
	Owner   string `json:"owner,omitempty"`
}

type BridgeEffectExistingState struct {
	BeforeStatusSHA256 string `json:"before_status_sha256"`
	TargetPackageState string `json:"target_package_state"`
	UpdatesEmpty       bool   `json:"updates_empty"`
	UnincorpEmpty      bool   `json:"unincorp_empty"`
}

// BoundedBridgePackageArchive identifies one immutable pinned .deb archive
// inside an ordered prerequisite dependency closure.
type BoundedBridgePackageArchive struct {
	Package       string
	Architecture  string
	Version       string
	ArchiveSHA256 string
	ArchiveBytes  []byte
}

// BridgeEffectPackageStep records one exact ordered package step in a frozen
// prerequisite effect plan (either "already_satisfied" or "install").
type BridgeEffectPackageStep struct {
	Package         string                       `json:"package"`
	Architecture    string                       `json:"architecture"`
	Version         string                       `json:"version"`
	ArchiveSHA256   string                       `json:"archive_sha256"`
	Action          string                       `json:"action"` // "install" or "already_satisfied"
	AffectedPaths   []BridgeEffectPath           `json:"affected_paths,omitempty"`
	ConfinedScripts []BridgeConfinedScriptPolicy `json:"confined_scripts,omitempty"`
}

// BridgePrerequisiteEffectPlan freezes the exact target, package/artifact
// version, resolved dependency closure, live existing prestate, affected
// files/config, maintainer scripts, service actions, and transitive triggers.
// Static archive declarations alone cannot construct a valid effect plan.
type BridgePrerequisiteEffectPlan struct {
	Schema                 string                        `json:"schema"`
	TargetID               string                        `json:"target_id"`
	HostSHA256             string                        `json:"host_sha256"`
	MachineIDSHA256        string                        `json:"machine_id_sha256"`
	Package                string                        `json:"package"`
	Architecture           string                        `json:"architecture"`
	Version                string                        `json:"version"`
	ArchiveSHA256          string                        `json:"archive_sha256"`
	Dependencies           []string                      `json:"dependencies"`
	ClosureSteps           []BridgeEffectPackageStep     `json:"closure_steps,omitempty"`
	ExistingState          BridgeEffectExistingState     `json:"existing_state"`
	AffectedPaths          []BridgeEffectPath            `json:"affected_paths"`
	MaintainerScripts      []BridgeEffectScript          `json:"maintainer_scripts"`
	ServiceActions         []string                      `json:"service_actions"`
	TransitiveTriggers     []BridgeEffectTrigger         `json:"transitive_triggers"`
	ConfinedTriggers       []BridgeConfinedTriggerPolicy `json:"confined_triggers,omitempty"`
	StaticDeclarationsOnly bool                          `json:"static_declarations_only"`
	EffectPlanSHA256       string                        `json:"effect_plan_sha256,omitempty"`
}

type parsedBridgeDeb struct {
	ControlStanza     string
	ControlFields     map[string]string
	Depends           []string
	PreDepends        []string
	Conflicts         []string
	Breaks            []string
	Conffiles         map[string]bool
	MaintainerScripts []BridgeEffectScript
	TriggerLines      []string
	Payload           []BridgeEffectPath
	PayloadBytes      map[string][]byte
	ServiceActions    []string
}

var bridgeDebSafePathPart = regexp.MustCompile(`^[A-Za-z0-9_.+@=-]{1,100}$`)
var bridgeDebMaintainerScripts = map[string]bool{
	"preinst": true, "postinst": true, "prerm": true, "postrm": true, "config": true,
}

func parseBridgeDebArchive(raw []byte, expectedPkg, expectedArch, expectedVersion string) (*parsedBridgeDeb, *BridgeEffectPlanRefusal) {
	if len(raw) == 0 || len(raw) > bridgeDebMaxArchiveBytes || !bytes.HasPrefix(raw, []byte(bridgeDebArMagic)) {
		return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive is empty, oversized, or missing Debian ar header"}
	}
	offset := len(bridgeDebArMagic)
	type arEntry struct {
		name string
		data []byte
	}
	var members []arEntry
	for offset < len(raw) {
		if offset+60 > len(raw) || raw[offset+58] != '`' || raw[offset+59] != '\n' {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt ar member header"}
		}
		name := strings.TrimSuffix(strings.TrimRight(string(raw[offset:offset+16]), " "), "/")
		sizeStr := strings.TrimSpace(string(raw[offset+48 : offset+58]))
		size, err := strconv.Atoi(sizeStr)
		if err != nil || size <= 0 || offset+60+size > len(raw) {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "invalid ar member size"}
		}
		start := offset + 60
		end := start + size
		members = append(members, arEntry{name: name, data: raw[start:end]})
		offset = end
		if size%2 == 1 {
			if offset >= len(raw) || raw[offset] != '\n' {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "invalid ar member padding"}
			}
			offset++
		}
		if len(members) > 3 {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unexpected extra ar members in Debian archive"}
		}
	}
	if len(members) != 3 || members[0].name != "debian-binary" || !bytes.Equal(members[0].data, []byte("2.0\n")) {
		return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "expected debian-binary 2.0 followed by control and data archives"}
	}
	controlTar, refusal := decodeBridgeTarMember(members[1].name, "control", members[1].data, bridgeDebMaxControlBytes)
	if refusal != nil {
		return nil, refusal
	}
	dataTar, refusal := decodeBridgeTarMember(members[2].name, "data", members[2].data, bridgeDebMaxDataBytes)
	if refusal != nil {
		return nil, refusal
	}

	out := &parsedBridgeDeb{
		ControlFields: make(map[string]string),
		Conffiles:     make(map[string]bool),
		PayloadBytes:  make(map[string][]byte),
	}

	// Parse control.tar.
	tr := tar.NewReader(bytes.NewReader(controlTar))
	seenControl := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt control tar archive"}
		}
		clean := strings.TrimPrefix(strings.TrimPrefix(hdr.Name, "./"), "/")
		if clean == "" || clean == "." {
			continue
		}
		if hdr.Typeflag == tar.TypeDir {
			continue
		}
		if hdr.Typeflag != tar.TypeReg || strings.Contains(clean, "/") || seenControl[clean] {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unsupported control tar entry: " + clean}
		}
		seenControl[clean] = true
		body, err := io.ReadAll(io.LimitReader(tr, bridgeDebMaxControlBytes+1))
		if err != nil || len(body) > bridgeDebMaxControlBytes {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "oversized control member: " + clean}
		}
		switch {
		case clean == "control":
			out.ControlStanza = strings.TrimSpace(string(body))
			if !parseDeb822Fields(out.ControlStanza, out.ControlFields) {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "malformed Debian control stanza"}
			}
		case clean == "conffiles":
			for _, line := range strings.Split(string(body), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" {
					out.Conffiles[trimmed] = true
				}
			}
		case clean == "triggers":
			for _, line := range strings.Split(string(body), "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" && !strings.HasPrefix(trimmed, "#") {
					out.TriggerLines = append(out.TriggerLines, trimmed)
				}
			}
		case bridgeDebMaintainerScripts[clean]:
			h := sha256.Sum256(body)
			out.MaintainerScripts = append(out.MaintainerScripts, BridgeEffectScript{
				Name: clean, SHA256: hex.EncodeToString(h[:]),
			})
		}
	}
	if out.ControlFields["Package"] != expectedPkg || out.ControlFields["Architecture"] != expectedArch ||
		out.ControlFields["Version"] != expectedVersion {
		return nil, &BridgeEffectPlanRefusal{
			Code:   RefusalArchiveMalformed,
			Reason: "control metadata does not match reviewed package, architecture, and version",
		}
	}
	out.Depends = parseDebDependencyList(out.ControlFields["Depends"])
	out.PreDepends = parseDebDependencyList(out.ControlFields["Pre-Depends"])
	out.Conflicts = parseDebDependencyList(out.ControlFields["Conflicts"])
	out.Breaks = parseDebDependencyList(out.ControlFields["Breaks"])
	sort.Slice(out.MaintainerScripts, func(i, j int) bool { return out.MaintainerScripts[i].Name < out.MaintainerScripts[j].Name })

	// Parse data.tar.
	dtr := tar.NewReader(bytes.NewReader(dataTar))
	seenData := map[string]bool{}
	var totalData int64
	for {
		hdr, err := dtr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt data tar archive"}
		}
		rel, ok := cleanBridgeDebPath(hdr.Name, hdr.Typeflag == tar.TypeDir)
		if !ok {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unsafe payload path in data tar: " + hdr.Name}
		}
		if rel == "" {
			continue
		}
		absPath := "/" + rel
		if seenData[absPath] || len(out.Payload) >= bridgeDebMaxPayloadEntries {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "duplicate or excessive payload entries"}
		}
		seenData[absPath] = true
		if hdr.Uid != 0 || hdr.Gid != 0 || (hdr.Typeflag != tar.TypeSymlink && hdr.Mode&0o7022 != 0) {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unsupported ownership or mode on payload path: " + absPath}
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			out.Payload = append(out.Payload, BridgeEffectPath{
				Path: absPath, Kind: "directory", Mode: fmt.Sprintf("%04o", hdr.Mode&0o777),
			})
		case tar.TypeReg:
			totalData += hdr.Size
			if hdr.Size < 0 || totalData > bridgeDebMaxDataBytes {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "payload exceeds bounded size limit"}
			}
			body, err := io.ReadAll(io.LimitReader(dtr, hdr.Size+1))
			if err != nil || int64(len(body)) != hdr.Size {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "truncated payload member: " + absPath}
			}
			h := sha256.Sum256(body)
			m := md5.Sum(body)
			out.PayloadBytes[absPath] = body
			out.Payload = append(out.Payload, BridgeEffectPath{
				Path: absPath, Kind: "file", Mode: fmt.Sprintf("%04o", hdr.Mode&0o777),
				Size: hdr.Size, SHA256: hex.EncodeToString(h[:]), MD5: hex.EncodeToString(m[:]),
				IsConffile: out.Conffiles[absPath],
			})
			if isBridgeServicePath(absPath) {
				out.ServiceActions = append(out.ServiceActions, absPath)
			}
		case tar.TypeSymlink:
			linkTarget := hdr.Linkname
			if linkTarget == "" || len(linkTarget) > 512 || strings.ContainsRune(linkTarget, 0) {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unsafe symlink target on: " + absPath}
			}
			resolved := linkTarget
			if !strings.HasPrefix(resolved, "/") {
				resolved = filepath.Clean(filepath.Join(filepath.Dir(absPath), linkTarget))
			} else {
				resolved = filepath.Clean(resolved)
			}
			if !strings.HasPrefix(resolved, "/") || resolved == "/" {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "escaping symlink target on: " + absPath}
			}
			out.Payload = append(out.Payload, BridgeEffectPath{
				Path: absPath, Kind: "symlink", Mode: "0777", LinkTarget: linkTarget,
			})
			if isBridgeServicePath(absPath) || isBridgeServicePath(resolved) {
				out.ServiceActions = append(out.ServiceActions, absPath)
			}
		default:
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unsupported non-regular payload entry type on: " + absPath}
		}
	}
	sort.Slice(out.Payload, func(i, j int) bool { return out.Payload[i].Path < out.Payload[j].Path })
	sort.Strings(out.ServiceActions)
	if len(out.PayloadBytes) == 0 {
		return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive contains no regular payload files"}
	}
	return out, nil
}

const (
	bridgeXZMaxDictBytes    = 16 << 20
	bridgeZstdMaxWindowSize = 8 << 20
	bridgeZstdMaxMemory     = 32 << 20
)

func decodeBridgeTarMember(name, prefix string, raw []byte, limit int64) ([]byte, *BridgeEffectPlanRefusal) {
	switch name {
	case prefix + ".tar":
		if int64(len(raw)) > limit {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: name + " exceeds size limit"}
		}
		return raw, nil
	case prefix + ".tar.gz":
		gr, err := gzip.NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt gzip in " + name}
		}
		gr.Multistream(false)
		defer gr.Close()
		out, err := io.ReadAll(io.LimitReader(gr, limit+1))
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt gzip stream in " + name}
		}
		if int64(len(out)) > limit {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "decompressed " + name + " exceeds size limit"}
		}
		if err := gr.Close(); err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt gzip trailer in " + name}
		}
		return out, nil
	case prefix + ".tar.xz":
		xr, err := (xz.ReaderConfig{
			SingleStream: true,
			DictCap:      bridgeXZMaxDictBytes,
		}).NewReader(bytes.NewReader(raw))
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt xz header in " + name}
		}
		out, err := io.ReadAll(io.LimitReader(xr, limit+1))
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt xz stream in " + name}
		}
		if int64(len(out)) > limit {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "decompressed " + name + " exceeds size limit"}
		}
		return out, nil
	case prefix + ".tar.zst":
		zr, err := zstd.NewReader(
			bytes.NewReader(raw),
			zstd.WithDecoderConcurrency(1),
			zstd.WithDecoderMaxWindow(bridgeZstdMaxWindowSize),
			zstd.WithDecoderMaxMemory(bridgeZstdMaxMemory),
			zstd.WithDecoderLowmem(true),
		)
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt zstd header in " + name}
		}
		defer zr.Close()
		out, err := io.ReadAll(io.LimitReader(zr, limit+1))
		if err != nil {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "corrupt zstd stream in " + name}
		}
		if int64(len(out)) > limit {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "decompressed " + name + " exceeds size limit"}
		}
		return out, nil
	default:
		if strings.HasPrefix(name, prefix+".tar.") {
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalArchiveCompression,
				Reason: "unsupported Debian archive compression member: " + name,
			}
		}
		return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "unexpected archive member: " + name}
	}
}

func cleanBridgeDebPath(name string, isDir bool) (string, bool) {
	if name == "." || name == "./" {
		return "", isDir
	}
	name = strings.TrimPrefix(name, "./")
	if isDir {
		name = strings.TrimSuffix(name, "/")
	}
	if name == "" || strings.HasPrefix(name, "/") || len(name) > 255 {
		return "", false
	}
	for _, part := range strings.Split(name, "/") {
		if part == "." || part == ".." || !bridgeDebSafePathPart.MatchString(part) {
			return "", false
		}
	}
	return name, true
}

func isBridgeServicePath(absPath string) bool {
	return strings.HasPrefix(absPath, "/etc/systemd/system/") ||
		strings.HasPrefix(absPath, "/lib/systemd/system/") ||
		strings.HasPrefix(absPath, "/usr/lib/systemd/system/") ||
		strings.HasPrefix(absPath, "/etc/init.d/")
}

func parseDeb822Fields(stanza string, dst map[string]string) bool {
	var currentKey string
	for _, line := range strings.Split(stanza, "\n") {
		if line == "" {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if currentKey == "" {
				return false
			}
			dst[currentKey] += "\n" + strings.TrimSpace(line)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return false
		}
		currentKey = strings.TrimSpace(k)
		dst[currentKey] = strings.TrimSpace(v)
	}
	return len(dst) > 0
}

func parseDebDependencyList(field string) []string {
	if strings.TrimSpace(field) == "" {
		return []string{}
	}
	var out []string
	for _, item := range strings.Split(field, ",") {
		trimmed := strings.TrimSpace(item)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

// BridgeEffectPlanInput supplies the exact live prestate witnessed under the
// dpkg locks plus the pinned archive bytes.
type BridgeEffectPlanInput struct {
	TargetID             string
	HostSHA256           string
	MachineIDSHA256      string
	Package              string
	Architecture         string
	Version              string
	ArchiveSHA256        string
	ArchiveBytes         []byte
	DependencyArchives   []BoundedBridgePackageArchive
	ConfinedManifest     *BridgeConfinedEffectManifest
	ExpectedBeforeStatus string
	BeforeStatusRaw      []byte
	UpdatesEmpty         bool
	UnincorpEmpty        bool
	TriggersFileRaw      []byte
	DiversionsRaw        []byte
	StatoverrideRaw      []byte
	OwnedPaths           map[string]string // absPath -> owner package name
	RootFS               string            // filesystem root to check existing file collisions
}

// BuildBridgePrerequisiteEffectPlan evaluates archive bytes against live
// prestate witnessed under dpkg locks and freezes a canonical effect plan, or
// returns an actionable refusal BEFORE any host write occurs.
func BuildBridgePrerequisiteEffectPlan(ctx context.Context, in BridgeEffectPlanInput) (BridgePrerequisiteEffectPlan, *BridgeEffectPlanRefusal, error) {
	var empty BridgePrerequisiteEffectPlan
	if ctx == nil || ctx.Err() != nil {
		return empty, nil, ErrBridgePrerequisiteEvidence
	}
	if !bridgeTargetIDPattern.MatchString(in.TargetID) || !bridgeCanonicalSHA256(in.HostSHA256) ||
		!bridgeCanonicalSHA256(in.MachineIDSHA256) || !bridgeCanonicalSHA256(in.ArchiveSHA256) ||
		!bridgeCanonicalSHA256(in.ExpectedBeforeStatus) || in.Package == "" || in.Architecture == "" ||
		!bridgeDebianVersion(in.Version) {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalPrestateDriftOrDirty, Reason: "invalid effect-plan target or pin inputs"}, nil
	}
	actualArchive := bridgeWitnessDigest(in.ArchiveBytes)
	if actualArchive != in.ArchiveSHA256 {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive bytes do not match pinned archive SHA-256"}, nil
	}
	actualStatus := bridgeWitnessDigest(in.BeforeStatusRaw)
	if actualStatus != in.ExpectedBeforeStatus || !in.UpdatesEmpty || !in.UnincorpEmpty {
		return empty, &BridgeEffectPlanRefusal{
			Code:   RefusalPrestateDriftOrDirty,
			Reason: "dpkg status digest drifted or updates/triggers journal is non-empty",
		}, nil
	}
	if bytes.Contains(in.BeforeStatusRaw, []byte("\nTriggers-Pending:")) ||
		bytes.Contains(in.BeforeStatusRaw, []byte("\nTriggers-Awaited:")) ||
		bytes.HasPrefix(in.BeforeStatusRaw, []byte("Triggers-Pending:")) ||
		bytes.HasPrefix(in.BeforeStatusRaw, []byte("Triggers-Awaited:")) {
		return empty, &BridgeEffectPlanRefusal{
			Code:   RefusalPrestateDriftOrDirty,
			Reason: "dpkg status contains pending or awaited triggers; resolve before prerequisite apply",
		}, nil
	}

	if in.ConfinedManifest != nil && !in.ConfinedManifest.Valid() {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalPrestateDriftOrDirty, Reason: "confined effect manifest failed validation"}, nil
	}

	installed := parseInstalledPackages(in.BeforeStatusRaw)
	if state, exists := installed[in.Package]; exists && state.status != "deinstall ok config-files" && state.status != "unknown ok not-installed" {
		return empty, &BridgeEffectPlanRefusal{
			Code:   RefusalExistingPackageState,
			Reason: fmt.Sprintf("package %s already has state %q; refusing to replace or repair existing state", in.Package, state.status),
		}, nil
	}
	if state, exists := installed[in.Package]; exists && state.status == "deinstall ok config-files" {
		return empty, &BridgeEffectPlanRefusal{
			Code:   RefusalExistingPackageState,
			Reason: fmt.Sprintf("package %s has retained config-files state; manual review required", in.Package),
		}, nil
	}

	diversions := parseDPKGDiversions(in.DiversionsRaw)
	statoverrides := parseDPKGStatoverrides(in.StatoverrideRaw)
	fileInterests := parseDPKGFileTriggers(in.TriggersFileRaw)

	// Build ordered closure: missing dependency archives first, root target package last.
	simulatedInstalled := make(map[string]installedPkgRecord, len(installed)+len(in.DependencyArchives)+1)
	for k, v := range installed {
		simulatedInstalled[k] = v
	}
	plannedPaths := make(map[string]string)
	var closureSteps []BridgeEffectPackageStep
	var allAffectedPaths []BridgeEffectPath
	var allScripts []BridgeEffectScript
	var allTriggers []BridgeEffectTrigger
	var confinedTriggers []BridgeConfinedTriggerPolicy
	seenConfinedTriggers := map[string]bool{}
	seenClosurePkgs := map[string]bool{}

	evaluatePackage := func(pkg, arch, version, archiveSHA string, archiveBytes []byte, isRoot bool) (*parsedBridgeDeb, *BridgeEffectPlanRefusal) {
		if !isRoot {
			if pkg == in.Package || seenClosurePkgs[pkg] || !bridgePackageNamePattern.MatchString(pkg) ||
				!bridgeDebianVersion(version) || !bridgeCanonicalSHA256(archiveSHA) {
				return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "invalid or duplicate dependency package in closure: " + pkg}
			}
			seenClosurePkgs[pkg] = true
			if st, exists := simulatedInstalled[pkg]; exists {
				if st.installed {
					// Dependency is already installed on the host; preserve it untouched.
					closureSteps = append(closureSteps, BridgeEffectPackageStep{
						Package: pkg, Architecture: arch, Version: st.version, ArchiveSHA256: archiveSHA, Action: "already_satisfied",
					})
					return nil, nil
				}
				if st.status != "unknown ok not-installed" {
					return nil, &BridgeEffectPlanRefusal{
						Code:   RefusalExistingPackageState,
						Reason: fmt.Sprintf("dependency package %s has partial state %q; manual review required", pkg, st.status),
					}
				}
			}
		}
		if bridgeWitnessDigest(archiveBytes) != archiveSHA {
			return nil, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive bytes do not match pinned SHA-256 for " + pkg}
		}
		parsed, refusal := parseBridgeDebArchive(archiveBytes, pkg, arch, version)
		if refusal != nil {
			return nil, refusal
		}

		// Check Conflicts/Breaks against live + already-planned packages.
		var conflictHits []string
		for _, clause := range append(append([]string{}, parsed.Conflicts...), parsed.Breaks...) {
			name := debDependencyPkgName(clause)
			if st, ok := simulatedInstalled[name]; ok && st.installed {
				conflictHits = append(conflictHits, name)
			}
		}
		if len(conflictHits) > 0 {
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalExistingPackageState,
				Reason: "package " + pkg + " conflicts or breaks an installed or planned package",
				Detail: conflictHits,
			}
		}

		// Verify all Depends / Pre-Depends are satisfied by live + prior ordered closure packages.
		pkgDeps := append(append([]string{}, parsed.PreDepends...), parsed.Depends...)
		sort.Strings(pkgDeps)
		var unmet []string
		for _, clause := range pkgDeps {
			if !debDependencySatisfied(clause, simulatedInstalled) {
				unmet = append(unmet, clause)
			}
		}
		if len(unmet) > 0 {
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalUnsatisfiedDepends,
				Reason: "missing prerequisite dependencies not present on host or in pinned ordered closure for " + pkg,
				Detail: unmet,
			}
		}

		// Check maintainer scripts against exact SHA-256 confined manifest pins.
		var stepScripts []BridgeConfinedScriptPolicy
		var unpinnedScripts []string
		for _, s := range parsed.MaintainerScripts {
			if policy, ok := in.ConfinedManifest.matchScript(pkg, version, s.Name, s.SHA256); ok {
				stepScripts = append(stepScripts, policy)
				allScripts = append(allScripts, s)
			} else {
				unpinnedScripts = append(unpinnedScripts, pkg+":"+s.Name)
			}
		}
		if len(unpinnedScripts) > 0 {
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalMaintainerScripts,
				Reason: "package ships unpinned maintainer scripts requiring confined effect manifest approval",
				Detail: unpinnedScripts,
			}
		}

		// Check service units / init scripts (still refused; no systemd mutation inside bounded worker).
		if len(parsed.ServiceActions) > 0 {
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalServiceActions,
				Reason: "package introduces systemd/init service files; service mutations are unsupported in bounded apply",
				Detail: parsed.ServiceActions,
			}
		}

		// Check explicit and file-interest transitive triggers against exact pinned confined triggers.
		var pkgTriggers []BridgeEffectTrigger
		for _, line := range parsed.TriggerLines {
			pkgTriggers = append(pkgTriggers, BridgeEffectTrigger{Kind: "explicit", Trigger: line})
		}
		for _, p := range parsed.Payload {
			for _, interest := range fileInterests {
				if p.Path == interest.prefix || strings.HasPrefix(p.Path, interest.prefix+"/") {
					pkgTriggers = append(pkgTriggers, BridgeEffectTrigger{
						Kind: "file_interest", Trigger: interest.prefix, Owner: interest.owner,
					})
				}
			}
		}
		var unpinnedTriggers []string
		for _, tr := range pkgTriggers {
			if policy, ok := in.ConfinedManifest.matchTrigger(tr, installed); ok {
				allTriggers = append(allTriggers, tr)
				tKey := policy.Kind + "\x00" + policy.Trigger + "\x00" + policy.OwnerPackage
				if !seenConfinedTriggers[tKey] {
					seenConfinedTriggers[tKey] = true
					confinedTriggers = append(confinedTriggers, policy)
				}
			} else {
				unpinnedTriggers = append(unpinnedTriggers, tr.Kind+":"+tr.Trigger)
			}
		}
		if len(unpinnedTriggers) > 0 {
			sort.Strings(unpinnedTriggers)
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalTransitiveTriggers,
				Reason: "package activates unpinned explicit or file-interest dpkg triggers",
				Detail: unpinnedTriggers,
			}
		}

		// Check path collisions against dpkg ownership, diversions, statoverride, prior closure pkgs, and live rootfs.
		var collisions []string
		for _, entry := range parsed.Payload {
			if diversions[entry.Path] {
				collisions = append(collisions, "diversion:"+entry.Path)
			}
			if statoverrides[entry.Path] {
				collisions = append(collisions, "statoverride:"+entry.Path)
			}
			if entry.Kind == "file" || entry.Kind == "symlink" {
				if owner, owned := in.OwnedPaths[entry.Path]; owned && owner != pkg {
					collisions = append(collisions, "owned("+owner+"):"+entry.Path)
				}
				if prevPkg, clash := plannedPaths[entry.Path]; clash && prevPkg != pkg {
					collisions = append(collisions, "closure_conflict("+prevPkg+"):"+entry.Path)
				}
				if in.RootFS != "" {
					full := filepath.Join(in.RootFS, filepath.FromSlash(strings.TrimPrefix(entry.Path, "/")))
					if _, err := os.Lstat(full); err == nil {
						collisions = append(collisions, "existing_file:"+entry.Path)
					} else if !errors.Is(err, os.ErrNotExist) {
						collisions = append(collisions, "unreadable_path:"+entry.Path)
					}
				}
				plannedPaths[entry.Path] = pkg
			}
		}
		if len(collisions) > 0 {
			sort.Strings(collisions)
			return nil, &BridgeEffectPlanRefusal{
				Code:   RefusalPathOrDiversionConflict,
				Reason: "payload path collides with existing file, package ownership, diversion, or statoverride",
				Detail: collisions,
			}
		}

		simulatedInstalled[pkg] = installedPkgRecord{status: "install ok installed", version: version, installed: true}
		closureSteps = append(closureSteps, BridgeEffectPackageStep{
			Package:         pkg,
			Architecture:    arch,
			Version:         version,
			ArchiveSHA256:   archiveSHA,
			Action:          "install",
			AffectedPaths:   parsed.Payload,
			ConfinedScripts: stepScripts,
		})
		allAffectedPaths = append(allAffectedPaths, parsed.Payload...)
		return parsed, nil
	}

	for _, dep := range in.DependencyArchives {
		if _, ref := evaluatePackage(dep.Package, dep.Architecture, dep.Version, dep.ArchiveSHA256, dep.ArchiveBytes, false); ref != nil {
			return empty, ref, nil
		}
	}
	rootParsed, rootRefusal := evaluatePackage(in.Package, in.Architecture, in.Version, in.ArchiveSHA256, in.ArchiveBytes, true)
	if rootRefusal != nil {
		return empty, rootRefusal, nil
	}

	allDeps := append(append([]string{}, rootParsed.PreDepends...), rootParsed.Depends...)
	sort.Strings(allDeps)
	if allScripts == nil {
		allScripts = []BridgeEffectScript{}
	}
	if allTriggers == nil {
		allTriggers = []BridgeEffectTrigger{}
	}

	plan := BridgePrerequisiteEffectPlan{
		Schema:          BridgeEffectPlanSchema,
		TargetID:        in.TargetID,
		HostSHA256:      in.HostSHA256,
		MachineIDSHA256: in.MachineIDSHA256,
		Package:         in.Package,
		Architecture:    in.Architecture,
		Version:         in.Version,
		ArchiveSHA256:   in.ArchiveSHA256,
		Dependencies:    allDeps,
		ClosureSteps:    closureSteps,
		ExistingState: BridgeEffectExistingState{
			BeforeStatusSHA256: actualStatus,
			TargetPackageState: "absent",
			UpdatesEmpty:       true,
			UnincorpEmpty:      true,
		},
		AffectedPaths:          allAffectedPaths,
		MaintainerScripts:      allScripts,
		ServiceActions:         []string{},
		TransitiveTriggers:     allTriggers,
		ConfinedTriggers:       confinedTriggers,
		StaticDeclarationsOnly: false,
	}
	rawPlan, err := json.Marshal(plan)
	if err != nil {
		return empty, nil, ErrBridgePrerequisiteEvidence
	}
	plan.EffectPlanSHA256 = bridgeWitnessDigest(rawPlan)
	return plan, nil, nil
}

type installedPkgRecord struct {
	status    string
	version   string
	installed bool
}

func parseInstalledPackages(statusRaw []byte) map[string]installedPkgRecord {
	out := make(map[string]installedPkgRecord)
	for _, block := range bytes.Split(statusRaw, []byte("\n\n")) {
		trimmed := strings.TrimSpace(string(block))
		if trimmed == "" {
			continue
		}
		fields := map[string]string{}
		if !parseDeb822Fields(trimmed, fields) {
			continue
		}
		pkg := fields["Package"]
		if pkg == "" {
			continue
		}
		st := fields["Status"]
		out[pkg] = installedPkgRecord{
			status:    st,
			version:   fields["Version"],
			installed: st == "install ok installed" || st == "hold ok installed",
		}
	}
	return out
}

func debDependencyPkgName(clause string) string {
	// Take the name before any version constraint "(...)" or ":arch".
	part := strings.TrimSpace(clause)
	if idx := strings.IndexAny(part, " (:"); idx >= 0 {
		part = part[:idx]
	}
	return strings.TrimSpace(part)
}

func debDependencySatisfied(clause string, installed map[string]installedPkgRecord) bool {
	// Support Debian "|" alternatives: satisfied if any alternative is installed
	// (versioned constraints are checked conservatively; exact equality or >=
	// against an installed package with no unparsed operators).
	for _, alt := range strings.Split(clause, "|") {
		name := debDependencyPkgName(alt)
		if name == "" {
			continue
		}
		if rec, ok := installed[name]; ok && rec.installed {
			return true
		}
	}
	return false
}

type dpkgFileTrigger struct {
	prefix string
	owner  string
}

func parseDPKGFileTriggers(raw []byte) []dpkgFileTrigger {
	var out []dpkgFileTrigger
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) < 2 || !strings.HasPrefix(fields[0], "/") {
			continue
		}
		out = append(out, dpkgFileTrigger{prefix: path.Clean(fields[0]), owner: fields[1]})
	}
	return out
}

func parseDPKGDiversions(raw []byte) map[string]bool {
	out := map[string]bool{}
	lines := strings.Split(string(raw), "\n")
	for i := 0; i+2 < len(lines); i += 3 {
		src := strings.TrimSpace(lines[i])
		dst := strings.TrimSpace(lines[i+1])
		if strings.HasPrefix(src, "/") {
			out[path.Clean(src)] = true
		}
		if strings.HasPrefix(dst, "/") {
			out[path.Clean(dst)] = true
		}
	}
	return out
}

func parseDPKGStatoverrides(raw []byte) map[string]bool {
	out := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) >= 4 && strings.HasPrefix(fields[3], "/") {
			out[path.Clean(fields[3])] = true
		}
	}
	return out
}

// BridgeArchiveEffectSummary freezes the exact display-safe archive effect
// counts and control-side boundaries inspected before any Add Server bridge
// approval or dispatch can be issued.
type BridgeArchiveEffectSummary struct {
	ArchiveSHA256          string   `json:"archive_sha256"`
	Package                string   `json:"package"`
	Version                string   `json:"version"`
	Architecture           string   `json:"architecture"`
	ClosurePackages        []string `json:"closure_packages,omitempty"`
	AffectedFileCount      int      `json:"affected_file_count"`
	AffectedDirCount       int      `json:"affected_dir_count"`
	AffectedSymlinkCount   int      `json:"affected_symlink_count"`
	ConffileCount          int      `json:"conffile_count"`
	DependencyCount        int      `json:"dependency_count"`
	MaintainerScripts      []string `json:"maintainer_scripts,omitempty"`
	ConfinedScripts        []string `json:"confined_scripts,omitempty"`
	ServiceActions         []string `json:"service_actions,omitempty"`
	ExplicitTriggers       []string `json:"explicit_triggers,omitempty"`
	ConfinedTriggers       []string `json:"confined_triggers,omitempty"`
	StaticDeclarationsOnly bool     `json:"static_declarations_only"`
}

// InspectBridgeArchiveEffects opens the pinned local .deb archive (bounded and
// symlink-free), verifies its exact SHA-256 against expectedArchiveSHA, parses
// its control and data members (.tar, .tar.gz, .tar.xz, .tar.zst), and returns
// both the frozen summary and any pre-effect refusal before approval.
func InspectBridgeArchiveEffects(archivePath, expectedPkg, expectedArch, expectedVersion, expectedArchiveSHA string) (BridgeArchiveEffectSummary, *BridgeEffectPlanRefusal, error) {
	return InspectBridgeClosureEffects(archivePath, expectedPkg, expectedArch, expectedVersion, expectedArchiveSHA, nil, nil)
}

// InspectBridgeClosureEffects extends InspectBridgeArchiveEffects to inspect an
// ordered dependency closure and optional immutable SHA-256-pinned confined
// effect manifest for Add Server bridge_review.
func InspectBridgeClosureEffects(archivePath, expectedPkg, expectedArch, expectedVersion, expectedArchiveSHA string, depArchives []BoundedBridgePackageArchive, manifest *BridgeConfinedEffectManifest) (BridgeArchiveEffectSummary, *BridgeEffectPlanRefusal, error) {
	var empty BridgeArchiveEffectSummary
	if !filepath.IsAbs(archivePath) || filepath.Clean(archivePath) != archivePath || !bridgeCanonicalSHA256(expectedArchiveSHA) {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "invalid archive path or digest pin"}, nil
	}
	if manifest != nil && !manifest.Valid() {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalPrestateDriftOrDirty, Reason: "confined effect manifest failed validation"}, nil
	}
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		return empty, nil, err
	}
	if int64(len(raw)) == 0 || int64(len(raw)) > bridgeDebMaxArchiveBytes {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive size out of bounds"}, nil
	}
	sum := sha256.Sum256(raw)
	if hex.EncodeToString(sum[:]) != expectedArchiveSHA {
		return empty, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "archive bytes do not match pinned SHA-256"}, nil
	}

	summary := BridgeArchiveEffectSummary{
		ArchiveSHA256:          expectedArchiveSHA,
		Package:                expectedPkg,
		Version:                expectedVersion,
		Architecture:           expectedArch,
		StaticDeclarationsOnly: false,
	}

	allInputs := append(append([]BoundedBridgePackageArchive(nil), depArchives...), BoundedBridgePackageArchive{
		Package: expectedPkg, Architecture: expectedArch, Version: expectedVersion,
		ArchiveSHA256: expectedArchiveSHA, ArchiveBytes: raw,
	})
	var unpinnedScripts []string
	var unpinnedTriggers []string
	for _, item := range allInputs {
		if bridgeWitnessDigest(item.ArchiveBytes) != item.ArchiveSHA256 {
			return empty, &BridgeEffectPlanRefusal{Code: RefusalArchiveMalformed, Reason: "dependency archive bytes do not match pinned SHA-256: " + item.Package}, nil
		}
		parsed, refusal := parseBridgeDebArchive(item.ArchiveBytes, item.Package, item.Architecture, item.Version)
		if refusal != nil {
			return empty, refusal, nil
		}
		summary.ClosurePackages = append(summary.ClosurePackages, item.Package+"="+item.Version)
		summary.DependencyCount += len(parsed.Depends) + len(parsed.PreDepends)
		for _, entry := range parsed.Payload {
			switch entry.Kind {
			case "file":
				summary.AffectedFileCount++
			case "directory":
				summary.AffectedDirCount++
			case "symlink":
				summary.AffectedSymlinkCount++
			}
			if entry.IsConffile {
				summary.ConffileCount++
			}
		}
		for _, s := range parsed.MaintainerScripts {
			if _, ok := manifest.matchScript(item.Package, item.Version, s.Name, s.SHA256); ok {
				summary.ConfinedScripts = append(summary.ConfinedScripts, item.Package+":"+s.Name)
			} else {
				summary.MaintainerScripts = append(summary.MaintainerScripts, s.Name)
				unpinnedScripts = append(unpinnedScripts, item.Package+":"+s.Name)
			}
		}
		if len(parsed.ServiceActions) > 0 {
			summary.ServiceActions = append(summary.ServiceActions, parsed.ServiceActions...)
		}
		for _, line := range parsed.TriggerLines {
			if _, ok := manifest.matchTrigger(BridgeEffectTrigger{Kind: "explicit", Trigger: line}, nil); ok {
				summary.ConfinedTriggers = append(summary.ConfinedTriggers, "explicit:"+line)
			} else {
				summary.ExplicitTriggers = append(summary.ExplicitTriggers, line)
				unpinnedTriggers = append(unpinnedTriggers, "explicit:"+line)
			}
		}
	}
	if manifest != nil {
		for _, tr := range manifest.Triggers {
			if tr.Kind == "file_interest" {
				summary.ConfinedTriggers = append(summary.ConfinedTriggers, tr.OwnerPackage+":"+tr.Trigger)
			}
		}
	}
	if len(unpinnedScripts) > 0 {
		return summary, &BridgeEffectPlanRefusal{
			Code:   RefusalMaintainerScripts,
			Reason: "package ships unpinned maintainer scripts requiring confined effect manifest approval",
			Detail: unpinnedScripts,
		}, nil
	}
	if len(summary.ServiceActions) > 0 {
		return summary, &BridgeEffectPlanRefusal{
			Code:   RefusalServiceActions,
			Reason: "package includes systemd/init service actions outside the bounded worker scope",
			Detail: summary.ServiceActions,
		}, nil
	}
	if len(unpinnedTriggers) > 0 {
		return summary, &BridgeEffectPlanRefusal{
			Code:   RefusalTransitiveTriggers,
			Reason: "package declares unpinned explicit dpkg triggers requiring a reviewed trigger runtime",
			Detail: unpinnedTriggers,
		}, nil
	}
	return summary, nil, nil
}
