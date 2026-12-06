//go:build linux

package main

import (
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestValidateInstalledCustodyExpectations(t *testing.T) {
	digest := func(c string) string { return strings.Repeat(c, 64) }
	owner := admission.Tier1OwnerIdentityPin{
		Host: "fixture", DomainBindingSequence: 7,
		OwnerClientLeaf: digest("a"), OwnerServerLeaf: digest("b"),
	}
	valid := installedCustodyExpectation{
		Enrollment: owner,
		OwnerCustodian: admission.OwnerCustodianPin{
			Authority: digest("c"), Scope: digest("d"), Lineage: digest("e"), Epoch: 3,
		},
		RetirementLineage: digest("f"), Checkpoint: digest("1"), WriterGeneration: 9,
	}
	tests := []struct {
		name string
		edit func(*installedCustodyExpectation)
	}{
		{"missing retirement lineage", func(p *installedCustodyExpectation) { p.RetirementLineage = "" }},
		{"retirement aliases owner checkpoint lineage", func(p *installedCustodyExpectation) { p.RetirementLineage = p.OwnerCustodian.Lineage }},
		{"zero checkpoint", func(p *installedCustodyExpectation) { p.Checkpoint = digest("0") }},
		{"missing writer generation", func(p *installedCustodyExpectation) { p.WriterGeneration = 0 }},
		{"missing custodian epoch", func(p *installedCustodyExpectation) { p.OwnerCustodian.Epoch = 0 }},
		{"missing custodian lineage", func(p *installedCustodyExpectation) { p.OwnerCustodian.Lineage = "" }},
		{"wrong domain binding", func(p *installedCustodyExpectation) { p.Enrollment.DomainBindingSequence++ }},
		{"wrong owner server leaf", func(p *installedCustodyExpectation) { p.Enrollment.OwnerServerLeaf = digest("2") }},
	}
	owners := []admission.Tier1OwnerIdentityPin{owner}
	if err := validateInstalledCustodyExpectations(owners, map[string]installedCustodyExpectation{owner.Host: valid}); err != nil {
		t.Fatalf("valid declaration refused: %v", err)
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pin := valid
			tc.edit(&pin)
			err := validateInstalledCustodyExpectations(owners, map[string]installedCustodyExpectation{owner.Host: pin})
			if !errors.Is(err, errGuardedOwnerCustody) {
				t.Fatalf("invalid declaration not refused: %v", err)
			}
		})
	}
	if err := validateInstalledCustodyExpectations(owners, nil); !errors.Is(err, errGuardedOwnerCustody) {
		t.Fatalf("missing host not refused: %v", err)
	}
	if err := validateInstalledCustodyExpectations(owners, map[string]installedCustodyExpectation{owner.Host: valid, "extra": valid}); !errors.Is(err, errGuardedOwnerCustody) {
		t.Fatalf("extra host not refused: %v", err)
	}
}
