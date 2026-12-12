//go:build linux

package main

import (
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
)

func TestFleetInventoryRetainedReaderPins(t *testing.T) {
	retained := dirinventory.ClientConfig{Host: "host-a", HostIdentitySHA256: strings.Repeat("a", 64), ServerSPKI: strings.Repeat("b", 64)}
	distinct := dirinventory.ClientConfig{Host: "host-b", HostIdentitySHA256: strings.Repeat("c", 64), ServerSPKI: strings.Repeat("d", 64)}
	m := &fleetEnrollmentManager{hosts: map[string]dirinventory.ClientConfig{retained.Host: retained}}
	current := func(c dirinventory.ClientConfig) (map[string]dirinventory.ClientConfig, error) {
		return m.inventoryConfigs([]fleetEnrollmentBundle{{Inventory: &c}})
	}
	if rows, err := current(distinct); err != nil || len(rows) != 1 || rows[distinct.Host] != distinct {
		t.Fatalf("withdrawn reader became eligible or unrelated host blocked: %v %v", rows, err)
	}
	for _, field := range []string{"identity", "key", "alias"} {
		t.Run(field, func(t *testing.T) {
			c := distinct
			switch field {
			case "identity":
				c.HostIdentitySHA256 = retained.HostIdentitySHA256
			case "key":
				c.ServerSPKI = retained.ServerSPKI
			case "alias":
				c.Host = retained.Host
			}
			if _, err := current(c); err != errConfig {
				t.Fatalf("accepted collision with retained reader: %v", err)
			}
		})
	}
	if rows, err := current(retained); err != nil || len(rows) != 1 || rows[retained.Host] != retained {
		t.Fatalf("exact restoration refused: %v %v", rows, err)
	}
}
