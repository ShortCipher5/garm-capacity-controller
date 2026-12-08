//go:build linux

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
)

func TestParseObserverPressureReviewerConfig(t *testing.T) {
	pin := func(i int) string { return fmt.Sprintf("%064x", i) }
	endpoint := func(i int) observerPressureReviewerEndpointConfig {
		return observerPressureReviewerEndpointConfig{fmt.Sprintf("127.0.0.1:%d", 31000+i), "pressure.test", pin(i), pin(i + 1)}
	}
	doc := observerPressureReviewerConfig{1, []observerPressureReviewerHostConfig{{"east", endpoint(1), endpoint(3)}, {"west", endpoint(5), endpoint(7)}}}
	encode := func(d observerPressureReviewerConfig) string {
		raw, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}
	roster := []string{"west", "east"}
	raw := encode(doc)
	if got, err := parseObserverPressureReviewerConfig(nil, roster, nil); got != nil || err != nil {
		t.Fatalf("omission not disabled: %v", err)
	}
	if got, err := parseObserverPressureReviewerConfig([]byte(raw), roster, nil); got == nil || err != nil || len(got.Hosts) != 2 {
		t.Fatalf("exact roster refused: %v", err)
	}
	refused := func(name, raw string, hosts, reserved []string) {
		t.Helper()
		if got, err := parseObserverPressureReviewerConfig([]byte(raw), hosts, reserved); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Errorf("%s: invalid document not refused: %v", name, err)
		}
	}
	refused("bad version", strings.Replace(raw, `"version":1`, `"version":0`, 1), roster, nil)
	refused("null", "null", roster, nil)
	refused("oversize", raw+strings.Repeat(" ", maxObserverPressureReviewerConfigBytes), roster, nil)
	refused("duplicate", strings.Replace(raw, `"version":1`, `"VERSION":1,"version":1`, 1), roster, nil)
	refused("trailing", raw+"{}", roster, nil)
	refused("secret field", strings.Replace(raw, `"address":`, `"privateKey":"no","address":`, 1), roster, nil)
	refused("foreign host", raw, []string{"east", "north"}, nil)
	refused("short roster", raw, []string{"east"}, nil)
	refused("reserved pin", raw, roster, []string{pin(3)})
	doc.Hosts[1].Enrollment.ServerSPKI = pin(1)
	refused("cross-host pin", encode(doc), roster, nil)
	doc.Hosts[1].Enrollment = endpoint(5)
	doc.Hosts[1].Enrollment.Address = doc.Hosts[0].Enrollment.Address
	refused("cross-host endpoint", encode(doc), roster, nil)
	doc.Hosts[1].Enrollment.Address = "192.0.2.5:443"
	refused("nonprivate endpoint", encode(doc), roster, nil)
}
