//go:build linux

package main

import (
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

// installedCustodyExpectation is a normalized validation input, not a wire or
// config-file format. These pins must come from trusted configuration, not be
// learned from the owner that is being checked.
type installedCustodyExpectation struct {
	Enrollment        admission.Tier1OwnerIdentityPin
	OwnerCustodian    admission.OwnerCustodianPin
	RetirementLineage string
	Checkpoint        string
	WriterGeneration  uint64
}

// validateInstalledCustodyExpectations checks exact coverage of activated
// enrollments. It checks declared pins only; it neither establishes live
// custody nor authorizes any storage backend or lifecycle mutation.
func validateInstalledCustodyExpectations(enrolled []admission.Tier1OwnerIdentityPin, expected map[string]installedCustodyExpectation) error {
	if len(enrolled) == 0 || len(enrolled) != len(expected) {
		return errGuardedOwnerCustody
	}
	seen := make(map[string]struct{}, len(enrolled))
	validHash := func(s string) bool {
		return isHex32(s) && s == strings.ToLower(s) && s != strings.Repeat("0", 64)
	}
	for _, owner := range enrolled {
		if _, duplicate := seen[owner.Host]; duplicate {
			return errGuardedOwnerCustody
		}
		seen[owner.Host] = struct{}{}
		pin, ok := expected[owner.Host]
		if !ok || owner.Host == "" || owner.DomainBindingSequence <= 0 ||
			!validHash(owner.OwnerClientLeaf) || !validHash(owner.OwnerServerLeaf) ||
			pin.Enrollment.Host != owner.Host || pin.Enrollment.DomainBindingSequence != owner.DomainBindingSequence ||
			pin.Enrollment.OwnerClientLeaf != owner.OwnerClientLeaf || pin.Enrollment.OwnerServerLeaf != owner.OwnerServerLeaf {
			return errGuardedOwnerCustody
		}
		c := pin.OwnerCustodian
		if !validHash(c.Authority) || !validHash(c.Scope) || !validHash(c.Lineage) ||
			c.Authority == c.Scope || c.Authority == c.Lineage || c.Scope == c.Lineage ||
			c.Epoch == 0 || c.Epoch > 1<<53-1 || pin.WriterGeneration == 0 ||
			!validHash(pin.RetirementLineage) || pin.RetirementLineage == c.Lineage || !validHash(pin.Checkpoint) {
			return errGuardedOwnerCustody
		}
	}
	return nil
}
