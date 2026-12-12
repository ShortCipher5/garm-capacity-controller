//go:build linux

package nativequota

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestReclamationConfirmationRequiresBothOriginalCaptures(t *testing.T) {
	l := DatasetLifetime{reader: &Reader{}, root: FilesystemIdentity{"tank/domain", "44", 500}, original: Observation{"tank/domain/guest", "9", 100, time.Now()}}
	tracker := ReclamationTracker{life: l, targets: map[string]bool{"9": true}}
	l.original.at = l.original.at.Add(time.Millisecond)
	if !tracker.matchesLifetime(l) {
		t.Fatal("independent captures of same original must match")
	}
	for name, mutate := range map[string]func(*DatasetLifetime){
		"reader":      func(x *DatasetLifetime) { x.reader = &Reader{} },
		"root":        func(x *DatasetLifetime) { x.root.guid = "88" },
		"quota":       func(x *DatasetLifetime) { x.original.bytes++ },
		"renamed":     func(x *DatasetLifetime) { x.original.dataset = "tank/domain/moved" },
		"replacement": func(x *DatasetLifetime) { x.original.guid = "66" },
	} {
		x := l
		mutate(&x)
		if tracker.matchesLifetime(x) {
			t.Fatalf("accepted %s", name)
		}
	}
	if _, err := tracker.ConfirmIdentityAbsence(t.Context(), l); err == nil {
		t.Fatal("missing physical pool reader")
	}
}

func TestQuotaCommandOutputIsBoundedOnPipeCopy(t *testing.T) {
	output := quotaOutput{limit: 4096}
	// Do not offer io.WriterTo on the source, as for a child process pipe.
	reader := struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 4097))}
	if _, err := io.Copy(&output, reader); err == nil || output.data.Len() > output.limit {
		t.Fatal("oversized evidence accepted")
	}
}

func TestRejectIncompleteQuotaAndDuplicateAccounting(t *testing.T) {
	truncated := []byte("tank/domain\tguid\t1\ntank/domain\ttype\tfilesystem\ntank/domain\tquota\t1")
	if _, err := parseFilesystem(truncated, "tank/domain"); err == nil {
		t.Fatal("partial filesystem identity")
	}
	if _, err := parse(truncated, "tank/domain", 1, time.Now()); err == nil {
		t.Fatal("partial quota")
	}
	if _, err := parsePool([]byte("tank\tguid\t\n"+poolFixture()), "tank"); err == nil {
		t.Fatal("empty duplicate pool identity")
	}
}
