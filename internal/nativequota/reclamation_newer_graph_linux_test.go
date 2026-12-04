//go:build linux

package nativequota

import (
	"testing"
	"time"
)

func TestReclamationGraphIsCheckedInNewerAbsenceInventory(t *testing.T) {
	life := DatasetLifetime{
		root:     FilesystemIdentity{"tank/domain", "2", 100},
		original: Observation{"tank/domain/guest", "42", 10, time.Now()},
	}
	baseSnap := inventoryIdentity{"tank/base@image", "44", "snapshot", "-", "off", "0"}
	tracker := ReclamationTracker{
		life: life, root: FilesystemIdentity{dataset: "tank", guid: "1"},
		targets:    map[string]bool{"42": true, "43": true},
		references: referenceBaseline([]inventoryIdentity{baseSnap}),
	}
	base := "tank\t1\tfilesystem\t-\t-\t-\ntank/domain\t2\tfilesystem\t-\t-\t-\n"
	source := "tank/base@image\t44\tsnapshot\t-\toff\t0\n"
	first := []byte(base + source)
	if err := life.assessAbsenceInventory(first, "tank", tracker.matchesReclamationInventory); err != nil {
		t.Fatal("unchanged graph should be observable", err)
	}
	for name, newer := range map[string]string{
		"retained child outside domain": base + source + "tank/moved\t43\tfilesystem\t-\t-\t-\n",
		"new clone graph":               base + source + "tank/clone\t45\tfilesystem\ttank/base@image\t-\t-\n",
		"loaded root identity differs":  "tank\t90\tfilesystem\t-\t-\t-\ntank/domain\t2\tfilesystem\t-\t-\t-\n" + source,
	} {
		t.Run(name, func(t *testing.T) {
			if err := life.assessAbsenceInventory([]byte(newer), "tank", nil); err != nil {
				t.Fatal("ordinary scoped original absence is unchanged", err)
			}
			if err := life.assessAbsenceInventory([]byte(newer), "tank", tracker.matchesReclamationInventory); err == nil {
				t.Fatal("newer inventory changed reclaim graph or its pool identity")
			}
		})
	}
}
