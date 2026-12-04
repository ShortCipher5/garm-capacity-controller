package incussetup

import (
	"errors"
	"strings"
	"testing"
)

const bridgeFixtureOtherDPKGRecord = "Package: xz-utils\nStatus: install ok installed\nArchitecture: amd64\nVersion: 5.8.1-1\nDescription: xz\n literal continuation, not a field\n\n"

func bridgeFixtureDPKGRecord(arch, status, version string) string {
	record := "Package: dnsmasq-base\nArchitecture: " + arch + "\nStatus: " + status + "\n"
	if version != "" {
		record += "Version: " + version + "\n"
	}
	return record + "\n"
}

func TestClassifyCompleteBridgeDPKGStatus(t *testing.T) {
	for _, tc := range []struct {
		name, inventory, arch string
		want                  bridgeDPKGStatusRow
	}{
		{"no target stanza in trusted complete bytes", bridgeFixtureOtherDPKGRecord, "amd64", bridgeDPKGStatusRow{state: bridgeDPKGNotPresent}},
		{"explicit clean noninstalled row", bridgeFixtureDPKGRecord("arm64", "purge ok not-installed", ""), "arm64", bridgeDPKGStatusRow{state: bridgeDPKGNotPresent}},
		{"exact native installed", bridgeFixtureOtherDPKGRecord + bridgeFixtureDPKGRecord("amd64", "install ok installed", "2.91-1+deb13u2"), "amd64", bridgeDPKGStatusRow{state: bridgeDPKGInstalled, version: "2.91-1+deb13u2"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := classifyCompleteBridgeDPKGStatus([]byte(tc.inventory), tc.arch)
			if err != nil || got != tc.want {
				t.Fatalf("unexpected classification %+v: %v", got, err)
			}
		})
	}
}

func TestClassifyCompleteBridgeDPKGStatusRejectsAmbiguity(t *testing.T) {
	clean := bridgeFixtureDPKGRecord("amd64", "install ok installed", "2.91-1")
	for _, tc := range []struct {
		name, inventory string
	}{
		{"empty", ""},
		{"blank", "\n\n"},
		{"command error", "dpkg-query: no packages found matching dnsmasq-base\n\n"},
		{"truncated record", strings.TrimSuffix(clean, "\n")},
		{"residual config", bridgeFixtureDPKGRecord("amd64", "deinstall ok config-files", "2.91-1")},
		{"unpacked", bridgeFixtureDPKGRecord("amd64", "install ok unpacked", "2.91-1")},
		{"half-configured", bridgeFixtureDPKGRecord("amd64", "install ok half-configured", "2.91-1")},
		{"reinstall required", bridgeFixtureDPKGRecord("amd64", "install reinstreq installed", "2.91-1")},
		{"unknown status", bridgeFixtureDPKGRecord("amd64", "install ok surprising", "2.91-1")},
		{"foreign arch even with a native row", clean + bridgeFixtureDPKGRecord("arm64", "install ok installed", "2.91-1")},
		{"architecture independent target", bridgeFixtureDPKGRecord("all", "install ok installed", "2.91-1")},
		{"noninstalled with version", bridgeFixtureDPKGRecord("amd64", "purge ok not-installed", "2.91-1")},
		{"installed without version", bridgeFixtureDPKGRecord("amd64", "install ok installed", "")},
		{"duplicate target", clean + clean},
		{"case alias", strings.Replace(clean, "Package:", "package:", 1)},
		{"duplicate status key", strings.Replace(clean, "Version:", "Status: purge ok not-installed\nVersion:", 1)},
		{"continuation after critical field", strings.Replace(clean, "Architecture:", " forged\nArchitecture:", 1)},
		{"duplicate ignored field", "Maintainer: a\nMaintainer: b\n" + clean},
		{"case-fold duplicate ignored field", "Maintainer: a\nmAiNTaINer: b\n" + clean},
		{"white-space-only continuation", "Description: package\n \t \n" + clean},
		{"invalid UTF-8 ignored field", "Description: \xff\n" + clean},
		{"ASCII control ignored field", "Description: \x1b\n" + clean},
		{"C1 control ignored field", "Description: \u0085\n" + clean},
		{"missing record identity", "Status: install ok installed\nArchitecture: amd64\nVersion: 2.91-1\n\n"},
		{"overlong line", "Ignored: " + strings.Repeat("a", maxBridgeDPKGStatusLine) + "\n" + clean},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := classifyCompleteBridgeDPKGStatus([]byte(tc.inventory), "amd64")
			if !errors.Is(err, errBridgeDPKGStatus) || got != (bridgeDPKGStatusRow{}) {
				t.Fatalf("unexpected classification %+v: %v", got, err)
			}
		})
	}
}
