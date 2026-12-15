package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func TestObservationImportStrictEnvelope(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := observations.Init(dir, "site", 7, 100); err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Add(-time.Minute)
	b, err := json.Marshal(observations.Event{Source: "fixture", EventID: "a", Kind: "queued", Repository: "repo", JobID: "job", OccurredAt: at, ObservedAt: at, Synthetic: true, Confidence: "provider"})
	if err != nil {
		t.Fatal(err)
	}
	line := string(b)
	for _, bad := range []string{line + "\n{", strings.Replace(line, `"synthetic":true,`, "", 1), `{"secret":1,` + line[1:], `{"kind":"completed",` + line[1:]} {
		if _, err := ingest(dir, "site", false, strings.NewReader(bad)); err == nil {
			t.Fatalf("accepted bad line %s", bad)
		}
	}
	if n, err := ingest(dir, "site", false, strings.NewReader(line)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
}
