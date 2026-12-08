//go:build linux && go1.26

package incussetup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"
	"golang.org/x/sys/unix"
)

func buildSyntheticDeb(t *testing.T, controlFiles, payloadFiles map[string][]byte, controlMemberName string) []byte {
	t.Helper()
	makeTar := func(files map[string][]byte, gzipped bool) []byte {
		var buf bytes.Buffer
		var tw *tar.Writer
		var gw *gzip.Writer
		if gzipped {
			gw = gzip.NewWriter(&buf)
			tw = tar.NewWriter(gw)
		} else {
			tw = tar.NewWriter(&buf)
		}
		for name, content := range files {
			hdr := &tar.Header{
				Name:     name,
				Mode:     0755,
				Size:     int64(len(content)),
				Typeflag: tar.TypeReg,
			}
			if strings.HasSuffix(name, "/") {
				hdr.Typeflag = tar.TypeDir
				hdr.Size = 0
				content = nil
			}
			if err := tw.WriteHeader(hdr); err != nil {
				t.Fatal(err)
			}
			if len(content) > 0 {
				if _, err := tw.Write(content); err != nil {
					t.Fatal(err)
				}
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		if gw != nil {
			if err := gw.Close(); err != nil {
				t.Fatal(err)
			}
		}
		return buf.Bytes()
	}

	writeArMember := func(out *bytes.Buffer, name string, data []byte) {
		header := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0100644, len(data))
		out.WriteString(header)
		out.Write(data)
		if len(data)%2 == 1 {
			out.WriteByte('\n')
		}
	}

	var ar bytes.Buffer
	ar.WriteString(bridgeDebArMagic)
	writeArMember(&ar, "debian-binary", []byte("2.0\n"))
	if controlMemberName == "" {
		controlMemberName = "control.tar.gz"
	}
	ctrlData := makeTar(controlFiles, strings.HasSuffix(controlMemberName, ".gz"))
	writeArMember(&ar, controlMemberName, ctrlData)
	dataMember := makeTar(payloadFiles, true)
	writeArMember(&ar, "data.tar.gz", dataMember)
	return ar.Bytes()
}

func setupFakeDPKGRoot(t *testing.T, statusText string) (root string, statusSHA string) {
	t.Helper()
	root = t.TempDir()
	dpkg := filepath.Join(root, "var/lib/dpkg")
	for _, sub := range []string{"updates", "triggers", "info"} {
		if err := os.MkdirAll(filepath.Join(dpkg, sub), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"lock-frontend", "lock", "triggers/Lock", "triggers/Unincorp"} {
		if err := os.WriteFile(filepath.Join(dpkg, name), nil, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dpkg, "status"), []byte(statusText), 0644); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(statusText))
	return root, hex.EncodeToString(sum[:])
}

func TestBoundedBridgePrerequisiteApplyFreezesEffectPlanInstallsAndHoldsPartial(t *testing.T) {
	ctx := context.Background()
	baseStatus := "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-1\n\n"
	baseControl := "Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1\nDepends: libc6\nDescription: bounded test\n"
	basePayload := map[string][]byte{
		"./usr/sbin/":        nil,
		"./usr/sbin/dnsmasq": []byte("#!/bin/synthetic-dnsmasq\n"),
	}
	validDeb := buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, basePayload, "control.tar.gz")
	debSum := sha256.Sum256(validDeb)
	debSHA := hex.EncodeToString(debSum[:])

	pin := func(c string) string { return strings.Repeat(c, 64) }

	// 1. Clean bounded apply succeeds, updates status/info/payload atomically, and freezes exact effect plan.
	root, statusSHA := setupFakeDPKGRoot(t, baseStatus)
	out, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
		BeforeStatusSHA: statusSHA, ArchiveSHA256: debSHA, ArchiveBytes: validDeb,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
	})
	if err != nil || refusal != nil {
		t.Fatalf("clean bounded apply failed: refusal=%v err=%v", refusal, err)
	}
	if out.EffectPlan.Schema != BridgeEffectPlanSchema || out.EffectPlan.StaticDeclarationsOnly ||
		!bridgeCanonicalSHA256(out.EffectPlan.EffectPlanSHA256) || out.AfterStatusSHA256 == statusSHA {
		t.Fatalf("unexpected effect plan / poststate: %+v", out)
	}
	gotBin, err := os.ReadFile(filepath.Join(root, "usr/sbin/dnsmasq"))
	if err != nil || !bytes.Equal(gotBin, basePayload["./usr/sbin/dnsmasq"]) {
		t.Fatalf("installed payload mismatch: %q %v", gotBin, err)
	}
	afterStatus, err := os.ReadFile(filepath.Join(root, "var/lib/dpkg/status"))
	if err != nil || !strings.Contains(string(afterStatus), "Package: dnsmasq-base\nStatus: install ok installed\n") {
		t.Fatalf("updated dpkg status missing installed package: %q", afterStatus)
	}
	if empty, err := dirIsEmpty(filepath.Join(root, "var/lib/dpkg/updates")); err != nil || !empty {
		t.Fatalf("updates journal not cleaned after verified commit: empty=%t err=%v", empty, err)
	}

	// Replaying against already-installed state must refuse without overwriting.
	_, refusal, err = ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("5"), PlanSHA256: pin("4"),
		BeforeStatusSHA: out.AfterStatusSHA256, ArchiveSHA256: debSHA, ArchiveBytes: validDeb,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
	})
	if err != nil || refusal == nil || refusal.Code != RefusalExistingPackageState {
		t.Fatalf("expected existing_package_state_unsupported on replay, got refusal=%v err=%v", refusal, err)
	}

	// 2. Partial apply / disconnect leaves durable journal marker in updates/ and holds subsequent attempts.
	partialRoot, partialStatusSHA := setupFakeDPKGRoot(t, baseStatus)
	_, _, partialErr := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: partialRoot, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("6"), PlanSHA256: pin("4"),
		BeforeStatusSHA: partialStatusSHA, ArchiveSHA256: debSHA, ArchiveBytes: validDeb,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
		FailAfterStage: "payload_staged",
	})
	if partialErr == nil {
		t.Fatal("expected simulated partial apply error")
	}
	if empty, _ := dirIsEmpty(filepath.Join(partialRoot, "var/lib/dpkg/updates")); empty {
		t.Fatal("partial apply failed to leave durable updates/ hold marker")
	}
	// Blind retry on the same host must fail closed with prestate_drift_or_dirty_journal.
	_, retryRefusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: partialRoot, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("7"), PlanSHA256: pin("4"),
		BeforeStatusSHA: partialStatusSHA, ArchiveSHA256: debSHA, ArchiveBytes: validDeb,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
	})
	if err != nil || retryRefusal == nil || retryRefusal.Code != RefusalPrestateDriftOrDirty {
		t.Fatalf("blind retry after partial apply was not held: refusal=%v err=%v", retryRefusal, err)
	}
}

func TestBoundedBridgePrerequisiteRefusesUnsupportedCasesBeforeAnyWrite(t *testing.T) {
	ctx := context.Background()
	baseStatus := "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-1\n\n"
	baseControl := "Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1\nDepends: libc6\n"
	basePayload := map[string][]byte{
		"./usr/sbin/":        nil,
		"./usr/sbin/dnsmasq": []byte("bin"),
	}
	pin := func(c string) string { return strings.Repeat(c, 64) }

	cases := []struct {
		name     string
		setup    func(root string) ([]byte, string)
		wantCode BridgeEffectPlanRefusalCode
	}{
		{
			name: "maintainer_script",
			setup: func(_ string) ([]byte, string) {
				deb := buildSyntheticDeb(t, map[string][]byte{
					"./control":  []byte(baseControl),
					"./postinst": []byte("#!/bin/sh\nexit 0\n"),
				}, basePayload, "control.tar.gz")
				return deb, ""
			},
			wantCode: RefusalMaintainerScripts,
		},
		{
			name: "service_unit",
			setup: func(_ string) ([]byte, string) {
				p := map[string][]byte{
					"./usr/sbin/dnsmasq":                   []byte("bin"),
					"./lib/systemd/system/dnsmasq.service": []byte("[Unit]\n"),
				}
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, p, "control.tar.gz"), ""
			},
			wantCode: RefusalServiceActions,
		},
		{
			name: "explicit_trigger",
			setup: func(_ string) ([]byte, string) {
				deb := buildSyntheticDeb(t, map[string][]byte{
					"./control":  []byte(baseControl),
					"./triggers": []byte("activate-noawait ldconfig\n"),
				}, basePayload, "control.tar.gz")
				return deb, ""
			},
			wantCode: RefusalTransitiveTriggers,
		},
		{
			name: "file_interest_trigger",
			setup: func(root string) ([]byte, string) {
				if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/triggers/File"), []byte("/usr/sbin man-db\n"), 0644); err != nil {
					t.Fatal(err)
				}
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, basePayload, "control.tar.gz"), ""
			},
			wantCode: RefusalTransitiveTriggers,
		},
		{
			name: "diversion_conflict",
			setup: func(root string) ([]byte, string) {
				if err := os.WriteFile(filepath.Join(root, "var/lib/dpkg/diversions"), []byte("/usr/sbin/dnsmasq\n/usr/sbin/dnsmasq.real\nlocal\n"), 0644); err != nil {
					t.Fatal(err)
				}
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, basePayload, "control.tar.gz"), ""
			},
			wantCode: RefusalPathOrDiversionConflict,
		},
		{
			name: "unsatisfied_dependency",
			setup: func(_ string) ([]byte, string) {
				ctrl := "Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1\nDepends: libc6, libmissing99\n"
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(ctrl)}, basePayload, "control.tar.gz"), ""
			},
			wantCode: RefusalUnsatisfiedDepends,
		},
		{
			name: "prestate_status_drift",
			setup: func(_ string) ([]byte, string) {
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, basePayload, "control.tar.gz"), pin("e")
			},
			wantCode: RefusalPrestateDriftOrDirty,
		},
		{
			name: "unsupported_bz2_compression",
			setup: func(_ string) ([]byte, string) {
				return buildSyntheticDeb(t, map[string][]byte{"./control": []byte(baseControl)}, basePayload, "control.tar.bz2"), ""
			},
			wantCode: RefusalArchiveCompression,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			root, statusSHA := setupFakeDPKGRoot(t, baseStatus)
			deb, overrideStatusSHA := tc.setup(root)
			if overrideStatusSHA != "" {
				statusSHA = overrideStatusSHA
			}
			debSum := sha256.Sum256(deb)
			_, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
				RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
				HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
				AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
				BeforeStatusSHA: statusSHA, ArchiveSHA256: hex.EncodeToString(debSum[:]), ArchiveBytes: deb,
				Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
			})
			if err != nil || refusal == nil || refusal.Code != tc.wantCode {
				t.Fatalf("got refusal=%v err=%v, want code=%q", refusal, err, tc.wantCode)
			}
			// Verify ZERO payload files were created on refusal.
			if _, statErr := os.Lstat(filepath.Join(root, "usr/sbin/dnsmasq")); !os.IsNotExist(statErr) {
				t.Fatalf("refused apply wrote payload file: %v", statErr)
			}
		})
	}
}

func buildCompressedTar(t *testing.T, files map[string][]byte, symlinks map[string]string, format string) []byte {
	t.Helper()
	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	for name, content := range files {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}
		if strings.HasSuffix(name, "/") {
			hdr.Typeflag = tar.TypeDir
			hdr.Size = 0
			content = nil
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if len(content) > 0 {
			if _, err := tw.Write(content); err != nil {
				t.Fatal(err)
			}
		}
	}
	for name, target := range symlinks {
		hdr := &tar.Header{
			Name:     name,
			Mode:     0777,
			Typeflag: tar.TypeSymlink,
			Linkname: target,
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return compressBytes(t, tarBuf.Bytes(), format)
}

func compressBytes(t *testing.T, raw []byte, format string) []byte {
	t.Helper()
	var out bytes.Buffer
	switch format {
	case "tar":
		return raw
	case "gz":
		gw := gzip.NewWriter(&out)
		if _, err := gw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	case "xz":
		xw, err := xz.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := xw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := xw.Close(); err != nil {
			t.Fatal(err)
		}
	case "zst":
		zw, err := zstd.NewWriter(&out)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := zw.Write(raw); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
	default:
		t.Fatalf("unknown format %q", format)
	}
	return out.Bytes()
}

func assembleArDeb(controlName string, controlData []byte, dataName string, dataData []byte) []byte {
	writeArMember := func(out *bytes.Buffer, name string, data []byte) {
		header := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8o%-10d`\n", name, 0, 0, 0, 0100644, len(data))
		out.WriteString(header)
		out.Write(data)
		if len(data)%2 == 1 {
			out.WriteByte('\n')
		}
	}
	var ar bytes.Buffer
	ar.WriteString(bridgeDebArMagic)
	writeArMember(&ar, "debian-binary", []byte("2.0\n"))
	writeArMember(&ar, controlName, controlData)
	writeArMember(&ar, dataName, dataData)
	return ar.Bytes()
}

func TestBoundedBridgeNativeXZAndZstdArchivesAndMalformedInputs(t *testing.T) {
	ctx := context.Background()
	baseStatus := "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-1\n\n"
	baseControl := map[string][]byte{
		"./control": []byte("Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1\nDepends: libc6\nDescription: native xz/zstd test\n"),
	}
	basePayload := map[string][]byte{
		"./usr/sbin/":        nil,
		"./usr/sbin/dnsmasq": []byte("#!/bin/authentic-compressed-dnsmasq\n"),
	}
	baseSymlinks := map[string]string{
		"./usr/sbin/dnsmasq-alias": "dnsmasq",
	}
	pin := func(c string) string { return strings.Repeat(c, 64) }

	// 1. Authentic .tar.xz, .tar.zst, and mixed .tar.xz/.tar.zst Debian archives.
	for _, combo := range []struct {
		name, ctrlExt, dataExt string
	}{
		{"both_xz", "xz", "xz"},
		{"both_zst", "zst", "zst"},
		{"mixed_xz_zst", "xz", "zst"},
	} {
		t.Run(combo.name, func(t *testing.T) {
			ctrlBytes := buildCompressedTar(t, baseControl, nil, combo.ctrlExt)
			dataBytes := buildCompressedTar(t, basePayload, baseSymlinks, combo.dataExt)
			deb := assembleArDeb("control.tar."+combo.ctrlExt, ctrlBytes, "data.tar."+combo.dataExt, dataBytes)
			sum := sha256.Sum256(deb)

			root, statusSHA := setupFakeDPKGRoot(t, baseStatus)
			out, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
				RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
				HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
				AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
				BeforeStatusSHA: statusSHA, ArchiveSHA256: hex.EncodeToString(sum[:]), ArchiveBytes: deb,
				Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
			})
			if err != nil || refusal != nil {
				t.Fatalf("%s apply failed: refusal=%v err=%v", combo.name, refusal, err)
			}
			if out.AfterStatusSHA256 == statusSHA {
				t.Fatal("status digest did not advance")
			}
			got, err := os.ReadFile(filepath.Join(root, "usr/sbin/dnsmasq"))
			if err != nil || !bytes.Equal(got, basePayload["./usr/sbin/dnsmasq"]) {
				t.Fatalf("extracted payload mismatch: %q %v", got, err)
			}
			linkTarget, err := os.Readlink(filepath.Join(root, "usr/sbin/dnsmasq-alias"))
			if err != nil || linkTarget != "dnsmasq" {
				t.Fatalf("extracted symlink mismatch: %q %v", linkTarget, err)
			}
		})
	}

	// 2. Corrupt, truncated, and decompression-bomb .xz and .zst inputs must refuse before writing.
	validXZ := buildCompressedTar(t, baseControl, nil, "xz")
	validZST := buildCompressedTar(t, baseControl, nil, "zst")
	validDataGZ := buildCompressedTar(t, basePayload, nil, "gz")
	bombRaw := bytes.Repeat([]byte{0}, bridgeDebMaxControlBytes+4096)
	bombXZ := compressBytes(t, bombRaw, "xz")
	bombZST := compressBytes(t, bombRaw, "zst")

	malformedCases := []struct {
		name string
		deb  []byte
	}{
		{"corrupt_xz", assembleArDeb("control.tar.xz", []byte("not-a-valid-xz-stream"), "data.tar.gz", validDataGZ)},
		{"truncated_xz", assembleArDeb("control.tar.xz", validXZ[:len(validXZ)/2], "data.tar.gz", validDataGZ)},
		{"corrupt_zst", assembleArDeb("control.tar.zst", []byte("not-a-valid-zstd-stream"), "data.tar.gz", validDataGZ)},
		{"truncated_zst", assembleArDeb("control.tar.zst", validZST[:len(validZST)/2], "data.tar.gz", validDataGZ)},
		{"decompression_bomb_xz", assembleArDeb("control.tar.xz", bombXZ, "data.tar.gz", validDataGZ)},
		{"decompression_bomb_zst", assembleArDeb("control.tar.zst", bombZST, "data.tar.gz", validDataGZ)},
	}
	for _, tc := range malformedCases {
		t.Run(tc.name, func(t *testing.T) {
			sum := sha256.Sum256(tc.deb)
			root, statusSHA := setupFakeDPKGRoot(t, baseStatus)
			_, refusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
				RootFS: root, OwnerUID: uint32(os.Getuid()), TargetID: "edge-1",
				HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
				AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
				BeforeStatusSHA: statusSHA, ArchiveSHA256: hex.EncodeToString(sum[:]), ArchiveBytes: tc.deb,
				Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
			})
			if err != nil || refusal == nil || refusal.Code != RefusalArchiveMalformed {
				t.Fatalf("%s expected RefusalArchiveMalformed, got refusal=%v err=%v", tc.name, refusal, err)
			}
			if _, statErr := os.Lstat(filepath.Join(root, "usr/sbin/dnsmasq")); !os.IsNotExist(statErr) {
				t.Fatalf("%s wrote payload file on refusal", tc.name)
			}
		})
	}
}

func TestBoundedBridgeWorkerCouplesWithTargetOwnerFrontendLockAndPoststateParser(t *testing.T) {
	ctx := context.Background()
	baseStatus := "Package: libc6\nStatus: install ok installed\nArchitecture: amd64\nVersion: 2.41-1\n\n"
	baseControl := map[string][]byte{
		"./control": []byte("Package: dnsmasq-base\nArchitecture: amd64\nVersion: 2.91-1\nDepends: libc6\nDescription: lock-coupled test\n"),
	}
	basePayload := map[string][]byte{
		"./usr/sbin/":        nil,
		"./usr/sbin/dnsmasq": []byte("#!/bin/lock-coupled-dnsmasq\n"),
	}
	ctrlBytes := buildCompressedTar(t, baseControl, nil, "xz")
	dataBytes := buildCompressedTar(t, basePayload, nil, "xz")
	deb := assembleArDeb("control.tar.xz", ctrlBytes, "data.tar.xz", dataBytes)
	debSum := sha256.Sum256(deb)
	debSHA := hex.EncodeToString(debSum[:])

	// Also verify InspectBridgeArchiveEffects on disk accepts the clean .tar.xz .deb
	// and refuses one with a postinst maintainer script.
	debFile := filepath.Join(t.TempDir(), "dnsmasq-base.deb")
	if err := os.WriteFile(debFile, deb, 0600); err != nil {
		t.Fatal(err)
	}
	summary, refusal, err := InspectBridgeArchiveEffects(debFile, "dnsmasq-base", "amd64", "2.91-1", debSHA)
	if err != nil || refusal != nil || summary.AffectedFileCount != 1 || summary.AffectedDirCount != 1 || summary.DependencyCount != 1 {
		t.Fatalf("InspectBridgeArchiveEffects clean .tar.xz failed: summary=%+v refusal=%v err=%v", summary, refusal, err)
	}

	scriptDeb := assembleArDeb("control.tar.xz", buildCompressedTar(t, map[string][]byte{
		"./control":  baseControl["./control"],
		"./postinst": []byte("#!/bin/sh\nadduser --system dnsmasq\n"),
	}, nil, "xz"), "data.tar.xz", dataBytes)
	scriptSum := sha256.Sum256(scriptDeb)
	scriptFile := filepath.Join(t.TempDir(), "dnsmasq-base-postinst.deb")
	if err := os.WriteFile(scriptFile, scriptDeb, 0600); err != nil {
		t.Fatal(err)
	}
	scriptSummary, scriptRefusal, err := InspectBridgeArchiveEffects(scriptFile, "dnsmasq-base", "amd64", "2.91-1", hex.EncodeToString(scriptSum[:]))
	if err != nil || scriptRefusal == nil || scriptRefusal.Code != RefusalMaintainerScripts || len(scriptSummary.MaintainerScripts) != 1 {
		t.Fatalf("InspectBridgeArchiveEffects did not refuse postinst: summary=%+v refusal=%v err=%v", scriptSummary, scriptRefusal, err)
	}

	// Simulate exact bridgeLaunchReviewedInstall lock sequence:
	// 1) Target owner holds lock-frontend across the entire apply.
	// 2) Target owner checks prestate with bridgeInspectInstallerDPKGState.
	// 3) Worker executes ExecuteBoundedBridgePrerequisiteApply under lock + triggers/Lock.
	// 4) Target owner reopens witness sources excluding lock-frontend and verifies poststate.
	root, statusSHA := setupFakeDPKGRoot(t, baseStatus)
	dpkgDir := filepath.Join(root, "var/lib/dpkg")
	owner := uint32(os.Getuid())
	dirFD, err := unix.Openat2(unix.AT_FDCWD, dpkgDir, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(dirFD)

	files, err := bridgeDPKGOpenWitnessSources(dirFD, owner)
	if err != nil {
		t.Fatal(err)
	}
	defer closeBridgeWitnessSources(files)
	if err := setBridgeDPKGWorkerLock(files[0], true); err != nil {
		t.Fatal(err)
	}
	defer setBridgeDPKGWorkerLock(files[0], false)

	before, err := bridgeInspectInstallerDPKGState(ctx, files)
	if err != nil || before.packageRow.state != bridgeDPKGNotPresent || fmt.Sprintf("%x", before.statusSHA256) != statusSHA {
		t.Fatalf("unexpected prestate: %+v err=%v", before, err)
	}

	pin := func(c string) string { return strings.Repeat(c, 64) }
	out, applyRefusal, err := ExecuteBoundedBridgePrerequisiteApply(ctx, BoundedBridgeApplyRequest{
		RootFS: root, OwnerUID: owner, TargetID: "edge-1",
		HostSHA256: pin("1"), MachineIDSHA256: pin("2"),
		AttemptSHA256: pin("3"), PlanSHA256: pin("4"),
		BeforeStatusSHA: statusSHA, ArchiveSHA256: debSHA, ArchiveBytes: deb,
		Package: "dnsmasq-base", Architecture: "amd64", Version: "2.91-1",
	})
	if err != nil || applyRefusal != nil {
		t.Fatalf("worker apply failed under held frontend lock: refusal=%v err=%v", applyRefusal, err)
	}

	postFiles, err := bridgeDPKGOpenWitnessSourcesExceptFrontend(dirFD, owner)
	if err != nil {
		t.Fatalf("reopening poststate sources failed: %v", err)
	}
	defer closeBridgeWitnessSources(postFiles)
	live, err := bridgeInspectInstallerDPKGState(ctx, postFiles)
	if err != nil || live.packageRow.state != bridgeDPKGInstalled || live.packageRow.version != "2.91-1" ||
		fmt.Sprintf("%x", live.statusSHA256) != out.AfterStatusSHA256 {
		t.Fatalf("target owner poststate parser mismatch: live=%+v wantSHA=%s err=%v", live, out.AfterStatusSHA256, err)
	}
}
