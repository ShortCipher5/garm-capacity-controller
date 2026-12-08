package incussetup

import (
	"errors"
	"strings"
	"testing"
)

func TestInspectBridgeDPKGTriggerCandidateNeedsCompleteExplicitEmptyUnincorp(t *testing.T) {
	status := []byte(bridgeFixtureOtherDPKGRecord) // No dnsmasq-base row.
	base, err := classifyCompleteBridgeDPKGStatus(status, "amd64")
	if err != nil || base.state != bridgeDPKGNotPresent {
		t.Fatalf("fixture needs a clean no-target classification: %+v, %v", base, err)
	}
	// Even if the separate updates directory observation is empty, dpkg
	// can have work recorded only in the independently locked Unincorp.
	for _, unincorp := range [][]byte{nil, []byte("/usr/share/example -\n"), []byte("\n"), []byte{0}} {
		got, err := inspectBridgeDPKGTriggerCandidate(status, "amd64", unincorp)
		if !errors.Is(err, errBridgeDPKGTriggerCandidate) || got != (bridgeDPKGTriggerCandidate{}) {
			t.Fatalf("missing or nonempty Unincorp approved: %q %+v, %v", unincorp, got, err)
		}
	}
	got, err := inspectBridgeDPKGTriggerCandidate(status, "amd64", []byte{})
	if err != nil || got.packageRow != base {
		t.Fatalf("exact candidate not retained: %+v, %v", got, err)
	}
}

func TestInspectBridgeDPKGTriggerCandidateRefusesPendingStatusForAnyPackage(t *testing.T) {
	inventory := bridgeFixtureOtherDPKGRecord +
		bridgeFixtureDPKGRecord("amd64", "install ok installed", "2.91-1")
	for _, tc := range []struct{ name, inventory string }{
		{"pending lifecycle", strings.Replace(inventory, "install ok installed", "install ok triggers-pending", 1)},
		{"awaited lifecycle", strings.Replace(inventory, "install ok installed", "install ok triggers-awaited", 1)},
		{"pending header", "Triggers-Pending: foo\n" + inventory},
		{"awaited header", "Triggers-Awaited: bar\n" + inventory},
		{"case-folded empty header", "Triggers-pEnDiNg:\n" + inventory},
		{"invalid full database", "invalid\n\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := inspectBridgeDPKGTriggerCandidate([]byte(tc.inventory), "amd64", []byte{})
			if !errors.Is(err, errBridgeDPKGTriggerCandidate) || got != (bridgeDPKGTriggerCandidate{}) {
				t.Fatalf("pending/ambiguous trigger state escaped: %+v, %v", got, err)
			}
		})
	}
	body := strings.Replace(inventory, " literal continuation, not a field", " Triggers-Pending: part of a description", 1)
	got, err := inspectBridgeDPKGTriggerCandidate([]byte(body), "amd64", []byte{})
	if err != nil || got.packageRow.state != bridgeDPKGInstalled || got.packageRow.version != "2.91-1" {
		t.Fatalf("unrelated description misread as a trigger field: %+v, %v", got, err)
	}
}
