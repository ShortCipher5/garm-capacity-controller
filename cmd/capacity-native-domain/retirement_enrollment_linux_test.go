//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestConfiguredCounterOwnerRefusesMissingIndependentEnrollment(t *testing.T) {
	server, closeOwner, err := newConfiguredGuardedOwner(t.Context(), nil, nativeapi.Policy{}, nil, nil, nil, nil, nil, controlConfig{EnableCounterCustody: true})
	if server != nil || closeOwner != nil || !errors.Is(err, errRetirementEnrollment) {
		t.Fatalf("configured counters did not refuse missing retirement enrollment: %v", err)
	}
}

func TestRetirementOwnerEnrollmentUnattestedAndMissingStayDisabled(t *testing.T) {
	check := retirementOwnerEnrollment("/no-installed-retirement-enrollment", nil, nil)
	for _, generation := range []string{"", strings.Repeat("a", 64)} {
		client, head, err := check(t.Context(), generation, strings.Repeat("b", 64))
		if !errors.Is(err, errRetirementEnrollment) || client != nil || head != (writeranchor.Head{}) {
			t.Fatalf("invalid or missing enrollment armed owner: %+v %v", head, err)
		}
	}
}

func TestRetirementOwnerEnrollmentRejectsAmbiguousAndUnpinnedConfig(t *testing.T) {
	in := retirementOwnerFile{
		Scope: strings.Repeat("a", 64), Generation: strings.Repeat("b", 64),
		Binding: writeranchor.Binding{Scope: strings.Repeat("a", 64), Authority: strings.Repeat("c", 64), Lineage: strings.Repeat("d", 64)},
		Head:    writeranchor.Head{Epoch: 1, CheckpointSHA256: strings.Repeat("e", 64)},
	}
	raw, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := decodeRetirementOwnerFile(raw); err != nil || got != in {
		t.Fatalf("exact retirement pins did not parse: %v", err)
	}
	for name, invalid := range map[string]string{
		"duplicate generation": strings.Replace(string(raw), `"owner_generation":`, `"owner_generation":"", "owner_generation":`, 1),
		"aliased scope":        strings.Replace(string(raw), `"owner_scope_sha256":`, `"OWNER_SCOPE_SHA256":`, 1),
		"duplicate head":       strings.Replace(string(raw), `"epoch":1`, `"epoch":2,"epoch":1`, 1),
		"wrong scope":          strings.Replace(string(raw), in.Scope, strings.Repeat("f", 64), 1),
		"zero epoch":           strings.Replace(string(raw), `"epoch":1`, `"epoch":0`, 1),
		"zero checkpoint":      strings.Replace(string(raw), in.Head.CheckpointSHA256, strings.Repeat("0", 64), 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeRetirementOwnerFile([]byte(invalid)); !errors.Is(err, errRetirementEnrollment) {
				t.Fatal("invalid retirement pins accepted", err)
			}
		})
	}
}
