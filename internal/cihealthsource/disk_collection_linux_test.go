//go:build linux

package cihealthsource

import (
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
)

type diskQualifiedFixture struct {
	*counterFixture
	qualified bool
}

func (f *diskQualifiedFixture) diskQualified() bool { return f.qualified }

func TestQualifiedMatrixForRequiresProvenDiskBinding(t *testing.T) {
	base := cihealth.ProviderCustodyMatrix()
	if qualifiedMatrixFor(base, &diskQualifiedFixture{counterFixture: newCounterFixture(), qualified: false}).Supports(cihealth.FactDiskCounters) {
		t.Fatal("unbound source gained disk capability")
	}
	upgraded := qualifiedMatrixFor(base, &diskQualifiedFixture{counterFixture: newCounterFixture(), qualified: true})
	for _, fact := range []cihealth.AttributionFact{cihealth.FactDiskCounters, cihealth.FactDiskReadBytes, cihealth.FactDiskWriteBytes, cihealth.FactDiskUsedBytes} {
		if !upgraded.Supports(fact) || !upgraded.ClassProves(cihealth.EvidenceProviderJobCustody, fact) {
			t.Fatalf("disk-qualified custody matrix missing %s", fact)
		}
	}
	if qualifiedMatrixFor(cihealth.DocumentedMatrix(), &diskQualifiedFixture{counterFixture: newCounterFixture(), qualified: true}).Supports(cihealth.FactDiskCounters) {
		t.Fatal("stock documented matrix must never gain disk capability")
	}

	remote := remoteOwnerCounterSource{}
	if remote.diskQualified() {
		t.Fatal("nil remote disk state reported qualified")
	}
	remote.disk = &atomic.Bool{}
	if remote.diskQualified() {
		t.Fatal("fresh remote source reported qualified before owner proof")
	}
	remote.disk.Store(true)
	if !remote.diskQualified() {
		t.Fatal("proven remote disk binding not recognized")
	}
}
