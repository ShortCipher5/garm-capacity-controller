//go:build linux

package main

import (
	"errors"
	"testing"
)

func TestAuthorityRequiresExplicitDisposableOptIn(t *testing.T) {
	if _, _, err := parse([]string{"serve", "/unused.json"}); !errors.Is(err, errDisabled) {
		t.Fatalf("authority served without the disposable opt-in: %v", err)
	}
	mode, _, err := parse([]string{"serve", "--allow-disposable-dir-egress", "/unused.json"})
	if err != nil || mode != "serve" {
		t.Fatalf("invalid opt-in parser result: %s, %v", mode, err)
	}
}
