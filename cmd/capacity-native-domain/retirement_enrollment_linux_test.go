//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestRetirementOwnerEnrollmentUnattestedAndMissingStayDisabled(t *testing.T) {
	check := retirementOwnerEnrollment("/no-installed-retirement-enrollment", nil, nil)
	for _, generation := range []string{"", strings.Repeat("a", 64)} {
		client, head, err := check(t.Context(), generation, strings.Repeat("b", 64))
		if err == nil || client != nil || head != (writeranchor.Head{}) {
			t.Fatalf("invalid or missing enrollment armed owner: %+v %v", head, err)
		}
	}
}
