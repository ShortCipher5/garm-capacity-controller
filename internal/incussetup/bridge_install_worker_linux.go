//go:build linux && go1.26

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
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const bridgeWorkerProgressPrefix = "garm-bridge-attempt-"

type bridgeWorkerProgressRecord struct {
	Stage              string `json:"stage"`
	AttemptSHA256      string `json:"attempt_sha256"`
	PlanSHA256         string `json:"plan_sha256"`
	BeforeStatusSHA256 string `json:"before_status_sha256"`
	ArchiveSHA256      string `json:"archive_sha256"`
	EffectPlanSHA256   string `json:"effect_plan_sha256"`
	Version            string `json:"version"`
}

// RunBridgeInstallWorker implements the restricted, one-attempt native worker
// protocol (`garm-bridge-prerequisite-install/worker-v1`) spawned by
// bridgeSpawnInstallWorker. It never invokes apt, dpkg, or a shell.
func RunBridgeInstallWorker(args []string) error {
	if os.Geteuid() != 0 || (len(args) != 7 && len(args) != 8) || args[1] != bridgeInstallArtifactProtocol {
		return ErrBridgePrerequisiteEvidence
	}
	attemptSHA, planSHA, beforeStatusSHA, archiveSHA, version := args[2], args[3], args[4], args[5], args[6]
	if !bridgeCanonicalSHA256(attemptSHA) || !bridgeCanonicalSHA256(planSHA) ||
		!bridgeCanonicalSHA256(beforeStatusSHA) || !bridgeCanonicalSHA256(archiveSHA) ||
		!bridgeDebianVersion(version) {
		return ErrBridgePrerequisiteEvidence
	}
	var closureSHA string
	if len(args) == 8 {
		closureSHA = args[7]
		if !bridgeCanonicalSHA256(closureSHA) {
			return ErrBridgePrerequisiteEvidence
		}
	}

	// Step 1: Private mount namespace + fresh /proc handshake with parent.
	if err := unix.Mount("", "/", "", unix.MS_REC|unix.MS_PRIVATE, ""); err != nil {
		return err
	}
	if err := unix.Mount("proc", "/proc", "proc", unix.MS_NOSUID|unix.MS_NOEXEC|unix.MS_NODEV, ""); err != nil {
		return err
	}
	readyWrite := os.NewFile(6, "ready-write")
	if readyWrite == nil {
		return ErrBridgePrerequisiteEvidence
	}
	if n, err := readyWrite.Write([]byte{1}); err != nil || n != 1 || readyWrite.Close() != nil {
		return ErrBridgePrerequisiteEvidence
	}
	gateRead := os.NewFile(5, "gate-read")
	if gateRead == nil {
		return ErrBridgePrerequisiteEvidence
	}
	var gate [2]byte
	n, err := io.ReadFull(gateRead, gate[:])
	_ = gateRead.Close()
	if n != 1 || !errors.Is(err, io.ErrUnexpectedEOF) || gate[0] != 1 {
		return ErrBridgePrerequisiteEvidence
	}

	// Step 2: Verify sealed read-only .deb archive descriptor on fd 4.
	archiveFile := os.NewFile(4, "sealed-archive")
	if archiveFile == nil {
		return ErrBridgePrerequisiteEvidence
	}
	defer archiveFile.Close()
	archiveBytes, err := readSealedBridgeWorkerArchive(archiveFile, archiveSHA)
	if err != nil {
		return err
	}

	// Optional Step 2b: Verify sealed read-only closure bundle (confined manifest +
	// dependency .deb archives) on fd 7 when provisioned by capacity-bridge-target-owner.
	var confinedManifest *BridgeConfinedEffectManifest
	var depArchives []BoundedBridgePackageArchive
	if closureSHA != "" {
		closureFile := os.NewFile(7, "sealed-closure")
		if closureFile == nil {
			return ErrBridgePrerequisiteEvidence
		}
		defer closureFile.Close()
		confinedManifest, depArchives, err = readSealedBridgeWorkerClosureBundle(closureFile, closureSHA)
		if err != nil {
			return err
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	_, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS:             "/",
		OwnerUID:           0,
		TargetID:           "local-target",
		HostSHA256:         planSHA,
		MachineIDSHA256:    attemptSHA,
		AttemptSHA256:      attemptSHA,
		PlanSHA256:         planSHA,
		BeforeStatusSHA:    beforeStatusSHA,
		ArchiveSHA256:      archiveSHA,
		ArchiveBytes:       archiveBytes,
		DependencyArchives: depArchives,
		ConfinedManifest:   confinedManifest,
		Package:            "dnsmasq-base",
		Architecture:       "amd64",
		Version:            version,
	})
	if err != nil || refusal != nil {
		if refusal != nil {
			return refusal
		}
		return err
	}
	return nil
}

type bridgeWorkerClosureBundle struct {
	Schema             string                        `json:"schema"`
	ConfinedManifest   *BridgeConfinedEffectManifest `json:"confined_manifest,omitempty"`
	DependencyArchives []BoundedBridgePackageArchive `json:"dependency_archives,omitempty"`
}

const bridgeWorkerClosureBundleSchema = "garm-bridge-worker-closure/v1"
const bridgeWorkerClosureBundleMaxBytes = 64 << 20

func sealBridgeWorkerClosureBundle(manifest *BridgeConfinedEffectManifest, deps []BoundedBridgePackageArchive) (*os.File, string, error) {
	raw, err := json.Marshal(bridgeWorkerClosureBundle{
		Schema:             bridgeWorkerClosureBundleSchema,
		ConfinedManifest:   manifest,
		DependencyArchives: deps,
	})
	if err != nil || len(raw) == 0 || len(raw) > bridgeWorkerClosureBundleMaxBytes {
		return nil, "", ErrBridgePrerequisiteEvidence
	}
	writer, err := unix.MemfdCreate("garm-bridge-closure", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_NOEXEC_SEAL)
	if err != nil {
		return nil, "", err
	}
	defer unix.Close(writer)
	for remaining := raw; len(remaining) > 0; {
		n, writeErr := unix.Write(writer, remaining)
		if writeErr != nil || n <= 0 || n > len(remaining) {
			return nil, "", ErrBridgePrerequisiteEvidence
		}
		remaining = remaining[n:]
	}
	if _, err := unix.FcntlInt(uintptr(writer), unix.F_ADD_SEALS, bridgeDPKGWorkerRequestSeals); err != nil {
		return nil, "", err
	}
	reader, err := unix.Open("/proc/self/fd/"+strconv.Itoa(writer), unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, "", err
	}
	return os.NewFile(uintptr(reader), "sealed-closure"), bridgeWitnessDigest(raw), nil
}

func readSealedBridgeWorkerClosureBundle(f *os.File, expectedSHA string) (*BridgeConfinedEffectManifest, []BoundedBridgePackageArchive, error) {
	if f == nil || !bridgeCanonicalSHA256(expectedSHA) {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	fd := int(f.Fd())
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || seals != bridgeDPKGWorkerRequestSeals {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Size <= 0 || st.Size > bridgeWorkerClosureBundleMaxBytes {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	raw := make([]byte, st.Size)
	for off := int64(0); off < st.Size; {
		n, err := f.ReadAt(raw[off:], off)
		if n <= 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return nil, nil, ErrBridgePrerequisiteEvidence
		}
		off += int64(n)
	}
	if bridgeWitnessDigest(raw) != expectedSHA {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	var bundle bridgeWorkerClosureBundle
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&bundle); err != nil || dec.Decode(new(any)) != io.EOF || bundle.Schema != bridgeWorkerClosureBundleSchema {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	if len(bundle.DependencyArchives) > 16 {
		return nil, nil, ErrBridgePrerequisiteEvidence
	}
	for _, dep := range bundle.DependencyArchives {
		if dep.Package == "" || dep.Architecture != "amd64" || dep.Version == "" || !bridgeCanonicalSHA256(dep.ArchiveSHA256) ||
			len(dep.ArchiveBytes) == 0 || bridgeWitnessDigest(dep.ArchiveBytes) != dep.ArchiveSHA256 {
			return nil, nil, ErrBridgePrerequisiteEvidence
		}
	}
	if bundle.ConfinedManifest != nil {
		manifestRaw, err := json.Marshal(bundle.ConfinedManifest)
		if err != nil {
			return nil, nil, ErrBridgePrerequisiteEvidence
		}
		validated, err := DecodeBridgeConfinedEffectManifest(manifestRaw, bridgeWitnessDigest(manifestRaw))
		if err != nil {
			return nil, nil, ErrBridgePrerequisiteEvidence
		}
		bundle.ConfinedManifest = validated
	}
	return bundle.ConfinedManifest, bundle.DependencyArchives, nil
}

func readSealedBridgeWorkerArchive(f *os.File, expectedSHA string) ([]byte, error) {
	fd := int(f.Fd())
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || seals != bridgeDPKGWorkerRequestSeals {
		return nil, ErrBridgePrerequisiteEvidence
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Size <= 0 || st.Size > bridgeDebMaxArchiveBytes {
		return nil, ErrBridgePrerequisiteEvidence
	}
	raw := make([]byte, st.Size)
	for off := int64(0); off < st.Size; {
		n, err := f.ReadAt(raw[off:], off)
		if n <= 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return nil, ErrBridgePrerequisiteEvidence
		}
		off += int64(n)
	}
	if bridgeWitnessDigest(raw) != expectedSHA {
		return nil, ErrBridgePrerequisiteEvidence
	}
	return raw, nil
}

type BoundedBridgeApplyRequest struct {
	RootFS             string
	OwnerUID           uint32
	TargetID           string
	HostSHA256         string
	MachineIDSHA256    string
	AttemptSHA256      string
	PlanSHA256         string
	BeforeStatusSHA    string
	ArchiveSHA256      string
	ArchiveBytes       []byte
	DependencyArchives []BoundedBridgePackageArchive
	ConfinedManifest   *BridgeConfinedEffectManifest
	Package            string
	Architecture       string
	Version            string
	// FailAfterStage is an optional test hook ("payload_staged", "scripts_applied",
	// or "triggers_started") to simulate crash/disconnect/partial apply and verify
	// durable hold semantics.
	FailAfterStage string
}

type BoundedBridgeApplyOutcome struct {
	EffectPlan        BridgePrerequisiteEffectPlan
	AfterStatusSHA256 string
}

// ExecuteBoundedBridgePrerequisiteApply acquires /var/lib/dpkg/lock and
// /var/lib/dpkg/triggers/Lock, rechecks live prestate and effect plan under
// those locks, journals progress in updates/ (so any crash/reboot/partial
// apply leaves a durable dirty-journal hold), writes payload + dpkg metadata
// atomically, and verifies poststate before releasing locks.
func ExecuteBoundedBridgePrerequisiteApply(ctx context.Context, req BoundedBridgeApplyRequest) (BoundedBridgeApplyOutcome, *BridgeEffectPlanRefusal, error) {
	var empty BoundedBridgeApplyOutcome
	if ctx == nil || ctx.Err() != nil || !filepath.IsAbs(req.RootFS) {
		return empty, nil, ErrBridgePrerequisiteEvidence
	}
	dpkgDir := filepath.Join(req.RootFS, "var/lib/dpkg")
	dpkgFD, err := unix.Openat2(unix.AT_FDCWD, dpkgDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return empty, nil, err
	}
	defer unix.Close(dpkgFD)

	// Open and lock /var/lib/dpkg/lock and /var/lib/dpkg/triggers/Lock (parent holds lock-frontend).
	dbLock, err := openOwnedDPKGFile(dpkgFD, "lock", req.OwnerUID, unix.O_RDWR)
	if err != nil {
		return empty, nil, err
	}
	defer dbLock.Close()
	if err := setBridgeDPKGWorkerLock(dbLock, true); err != nil {
		return empty, nil, err
	}
	defer func() { _ = setBridgeDPKGWorkerLock(dbLock, false) }()

	triggersDirFD, err := unix.Openat(dpkgFD, "triggers", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return empty, nil, err
	}
	defer unix.Close(triggersDirFD)
	trigLock, err := openOwnedDPKGFile(triggersDirFD, "Lock", req.OwnerUID, unix.O_RDWR)
	if err != nil {
		return empty, nil, err
	}
	defer trigLock.Close()
	if err := setBridgeDPKGWorkerLock(trigLock, true); err != nil {
		return empty, nil, err
	}
	defer func() { _ = setBridgeDPKGWorkerLock(trigLock, false) }()

	// Read live prestate under the held locks.
	statusRaw, err := readOptionalDPKGFile(dpkgDir, "status", 16<<20, true)
	if err != nil {
		return empty, nil, err
	}
	updatesEmpty, err := dirIsEmpty(filepath.Join(dpkgDir, "updates"))
	if err != nil {
		return empty, nil, err
	}
	unincorpRaw, err := readOptionalDPKGFile(filepath.Join(dpkgDir, "triggers"), "Unincorp", 1<<20, false)
	if err != nil {
		return empty, nil, err
	}
	triggersFileRaw, err := readOptionalDPKGFile(filepath.Join(dpkgDir, "triggers"), "File", 4<<20, false)
	if err != nil {
		return empty, nil, err
	}
	diversionsRaw, err := readOptionalDPKGFile(dpkgDir, "diversions", 4<<20, false)
	if err != nil {
		return empty, nil, err
	}
	statoverrideRaw, err := readOptionalDPKGFile(dpkgDir, "statoverride", 4<<20, false)
	if err != nil {
		return empty, nil, err
	}
	ownedPaths, err := readDPKGOwnedPaths(filepath.Join(dpkgDir, "info"))
	if err != nil {
		return empty, nil, err
	}

	plan, refusal, err := BuildBridgePrerequisiteEffectPlan(ctx, BridgeEffectPlanInput{
		TargetID:             req.TargetID,
		HostSHA256:           req.HostSHA256,
		MachineIDSHA256:      req.MachineIDSHA256,
		Package:              req.Package,
		Architecture:         req.Architecture,
		Version:              req.Version,
		ArchiveSHA256:        req.ArchiveSHA256,
		ArchiveBytes:         req.ArchiveBytes,
		DependencyArchives:   req.DependencyArchives,
		ConfinedManifest:     req.ConfinedManifest,
		ExpectedBeforeStatus: req.BeforeStatusSHA,
		BeforeStatusRaw:      statusRaw,
		UpdatesEmpty:         updatesEmpty,
		UnincorpEmpty:        len(unincorpRaw) == 0,
		TriggersFileRaw:      triggersFileRaw,
		DiversionsRaw:        diversionsRaw,
		StatoverrideRaw:      statoverrideRaw,
		OwnedPaths:           ownedPaths,
		RootFS:               req.RootFS,
	})
	if err != nil || refusal != nil {
		return empty, refusal, err
	}

	// Parse all archives scheduled for installation before journaling or writing anything.
	archivesByPkg := make(map[string]BoundedBridgePackageArchive, len(req.DependencyArchives)+1)
	for _, dep := range req.DependencyArchives {
		archivesByPkg[dep.Package] = dep
	}
	archivesByPkg[req.Package] = BoundedBridgePackageArchive{
		Package: req.Package, Architecture: req.Architecture, Version: req.Version,
		ArchiveSHA256: req.ArchiveSHA256, ArchiveBytes: req.ArchiveBytes,
	}
	parsedByPkg := make(map[string]*parsedBridgeDeb, len(plan.ClosureSteps))
	for _, step := range plan.ClosureSteps {
		if step.Action != "install" {
			continue
		}
		item, ok := archivesByPkg[step.Package]
		if !ok {
			return empty, nil, ErrBridgePrerequisiteEvidence
		}
		p, parseRefusal := parseBridgeDebArchive(item.ArchiveBytes, item.Package, item.Architecture, item.Version)
		if parseRefusal != nil {
			return empty, parseRefusal, nil
		}
		parsedByPkg[step.Package] = p
	}

	// Journal progress BEFORE first filesystem effect so crash/disconnect/reboot
	// leaves a non-empty updates/ marker forcing operator review (never blind replay).
	updatesDir := filepath.Join(dpkgDir, "updates")
	journalPath := filepath.Join(updatesDir, bridgeWorkerProgressPrefix+req.AttemptSHA256[:16])
	writeProgress := func(stage string) error {
		rec := bridgeWorkerProgressRecord{
			Stage:              stage,
			AttemptSHA256:      req.AttemptSHA256,
			PlanSHA256:         req.PlanSHA256,
			BeforeStatusSHA256: req.BeforeStatusSHA,
			ArchiveSHA256:      req.ArchiveSHA256,
			EffectPlanSHA256:   plan.EffectPlanSHA256,
			Version:            req.Version,
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return atomicWriteFile(journalPath, raw, 0600)
	}
	if err := writeProgress("prestate_verified"); err != nil {
		return empty, nil, err
	}

	infoDir := filepath.Join(dpkgDir, "info")
	if err := os.MkdirAll(infoDir, 0755); err != nil {
		return empty, nil, err
	}
	currentStatus := bytes.Clone(statusRaw)

	// Install each planned closure package in topological order (missing dependencies first, root last).
	for _, step := range plan.ClosureSteps {
		if step.Action != "install" {
			continue
		}
		parsed := parsedByPkg[step.Package]
		if parsed == nil {
			return empty, nil, ErrBridgePrerequisiteEvidence
		}
		if err := writeProgress("payload_staging:" + step.Package); err != nil {
			return empty, nil, err
		}
		var listLines []string
		var md5Lines []string
		for _, entry := range step.AffectedPaths {
			rel := strings.TrimPrefix(entry.Path, "/")
			dest := filepath.Join(req.RootFS, filepath.FromSlash(rel))
			modeVal, err := strconv.ParseUint(entry.Mode, 8, 32)
			if err != nil {
				return empty, nil, ErrBridgePrerequisiteEvidence
			}
			if entry.Kind == "directory" {
				if err := os.MkdirAll(dest, os.FileMode(modeVal)); err != nil {
					return empty, nil, err
				}
				listLines = append(listLines, entry.Path)
				continue
			}
			if entry.Kind == "symlink" {
				if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
					return empty, nil, err
				}
				if _, err := os.Lstat(dest); err == nil {
					return empty, nil, ErrBridgePrerequisiteEvidence
				}
				if err := os.Symlink(entry.LinkTarget, dest); err != nil {
					return empty, nil, err
				}
				if err := syncDir(filepath.Dir(dest)); err != nil {
					return empty, nil, err
				}
				listLines = append(listLines, entry.Path)
				continue
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
				return empty, nil, err
			}
			body, ok := parsed.PayloadBytes[entry.Path]
			if !ok {
				return empty, nil, ErrBridgePrerequisiteEvidence
			}
			if err := atomicWriteFileExclusiveNew(dest, body, os.FileMode(modeVal)); err != nil {
				return empty, nil, err
			}
			listLines = append(listLines, entry.Path)
			md5Lines = append(md5Lines, fmt.Sprintf("%s  %s", entry.MD5, rel))
		}

		if err := writeProgress("payload_staged:" + step.Package); err != nil {
			return empty, nil, err
		}
		if req.FailAfterStage == "payload_staged" {
			return empty, nil, errors.New("simulated disconnect after payload_staged; durable hold retained")
		}

		// Execute audited, SHA-256-pinned confined declarative script actions (zero shell/adduser).
		for _, scriptPolicy := range step.ConfinedScripts {
			for _, action := range scriptPolicy.Actions {
				if err := executeConfinedScriptAction(req.RootFS, req.OwnerUID, action); err != nil {
					return empty, nil, err
				}
			}
		}
		if len(step.ConfinedScripts) > 0 {
			if err := writeProgress("scripts_applied:" + step.Package); err != nil {
				return empty, nil, err
			}
			if req.FailAfterStage == "scripts_applied" {
				return empty, nil, errors.New("simulated disconnect after scripts_applied; durable hold retained")
			}
		}

		// Write dpkg info metadata (.list and .md5sums).
		listData := []byte(strings.Join(listLines, "\n") + "\n")
		if err := atomicWriteFile(filepath.Join(infoDir, step.Package+".list"), listData, 0644); err != nil {
			return empty, nil, err
		}
		md5Data := []byte(strings.Join(md5Lines, "\n") + "\n")
		if err := atomicWriteFile(filepath.Join(infoDir, step.Package+".md5sums"), md5Data, 0644); err != nil {
			return empty, nil, err
		}

		// Commit updated /var/lib/dpkg/status atomically with Debian '\n\n' terminator.
		newStanza := buildInstalledStatusStanza(parsed.ControlStanza)
		var nextStatus bytes.Buffer
		trimmedBefore := bytes.TrimRight(currentStatus, "\n")
		if len(trimmedBefore) > 0 {
			nextStatus.Write(trimmedBefore)
			nextStatus.WriteString("\n\n")
		}
		nextStatus.WriteString(newStanza)
		nextStatus.WriteString("\n\n")
		currentStatus = nextStatus.Bytes()
		if err := atomicWriteFile(filepath.Join(dpkgDir, "status"), currentStatus, 0644); err != nil {
			return empty, nil, err
		}
		if err := writeProgress("status_committed:" + step.Package); err != nil {
			return empty, nil, err
		}
	}

	// Execute manifest-pinned confined trigger tools (e.g. verified /usr/bin/mandb fd).
	if len(plan.ConfinedTriggers) > 0 {
		if err := writeProgress("triggers_started"); err != nil {
			return empty, nil, err
		}
		if req.FailAfterStage == "triggers_started" {
			return empty, nil, errors.New("simulated disconnect after triggers_started; durable hold retained")
		}
		for _, trigPolicy := range plan.ConfinedTriggers {
			if err := verifyAndExecutePinnedTriggerTool(ctx, req.RootFS, req.OwnerUID, trigPolicy); err != nil {
				return empty, nil, err
			}
		}
		if err := writeProgress("triggers_completed"); err != nil {
			return empty, nil, err
		}
	}

	// Verify poststate under still-held locks BEFORE removing the durable journal marker.
	afterRaw, err := readOptionalDPKGFile(dpkgDir, "status", 16<<20, true)
	if err != nil {
		return empty, nil, err
	}
	unincorpAfter, err := readOptionalDPKGFile(filepath.Join(dpkgDir, "triggers"), "Unincorp", 1<<20, false)
	if err != nil || len(unincorpAfter) != 0 {
		return empty, nil, ErrBridgePrerequisiteEvidence
	}
	afterDigest := sha256.Sum256(afterRaw)
	afterHex := hex.EncodeToString(afterDigest[:])
	installedAfter := parseInstalledPackages(afterRaw)
	for _, step := range plan.ClosureSteps {
		if step.Action != "install" {
			continue
		}
		rec, ok := installedAfter[step.Package]
		if !ok || !rec.installed || rec.version != step.Version {
			return empty, nil, ErrBridgePrerequisiteEvidence
		}
	}
	if afterHex == req.BeforeStatusSHA {
		return empty, nil, ErrBridgePrerequisiteEvidence
	}

	// Clean up durable in-progress journal marker only after full poststate verification succeeded.
	if err := os.Remove(journalPath); err != nil {
		return empty, nil, err
	}
	if err := syncDir(updatesDir); err != nil {
		return empty, nil, err
	}

	return BoundedBridgeApplyOutcome{
		EffectPlan:        plan,
		AfterStatusSHA256: afterHex,
	}, nil, nil
}

func buildInstalledStatusStanza(controlStanza string) string {
	var lines []string
	insertedStatus := false
	for _, line := range strings.Split(strings.TrimSpace(controlStanza), "\n") {
		if strings.HasPrefix(line, "Status:") {
			continue
		}
		lines = append(lines, line)
		if !insertedStatus && strings.HasPrefix(line, "Package:") {
			lines = append(lines, "Status: install ok installed")
			insertedStatus = true
		}
	}
	if !insertedStatus {
		lines = append([]string{"Status: install ok installed"}, lines...)
	}
	return strings.Join(lines, "\n")
}

func openOwnedDPKGFile(dirFD int, name string, owner uint32, flags int) (*os.File, error) {
	fd, err := unix.Openat(dirFD, name, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != owner || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Nlink != 1 {
		_ = unix.Close(fd)
		return nil, ErrBridgePrerequisiteEvidence
	}
	return os.NewFile(uintptr(fd), name), nil
}

func readOptionalDPKGFile(dir, name string, limit int64, required bool) ([]byte, error) {
	p := filepath.Join(dir, name)
	raw, err := os.ReadFile(p)
	if errors.Is(err, os.ErrNotExist) && !required {
		return nil, nil
	}
	if err != nil || int64(len(raw)) > limit {
		return nil, ErrBridgePrerequisiteEvidence
	}
	return raw, nil
}

func dirIsEmpty(dir string) (bool, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	return len(entries) == 0, nil
}

func readDPKGOwnedPaths(infoDir string) (map[string]string, error) {
	owned := map[string]string{}
	entries, err := os.ReadDir(infoDir)
	if errors.Is(err, os.ErrNotExist) {
		return owned, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".list") {
			continue
		}
		pkg := strings.TrimSuffix(e.Name(), ".list")
		if base, _, ok := strings.Cut(pkg, ":"); ok {
			pkg = base
		}
		raw, err := os.ReadFile(filepath.Join(infoDir, e.Name()))
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(raw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "/") {
				owned[trimmed] = pkg
			}
		}
	}
	return owned, nil
}

func atomicWriteFile(dest string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(dest)
	tmp := filepath.Join(dir, ".garm-tmp-"+filepath.Base(dest)+"-"+strconv.FormatInt(time.Now().UnixNano(), 10))
	fd, err := unix.Open(tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, uint32(mode))
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, dest); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return syncDir(dir)
}

func atomicWriteFileExclusiveNew(dest string, data []byte, mode os.FileMode) error {
	if _, err := os.Lstat(dest); err == nil {
		return ErrBridgePrerequisiteEvidence
	}
	return atomicWriteFile(dest, data, mode)
}

func syncDir(dir string) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	return unix.Fsync(fd)
}
