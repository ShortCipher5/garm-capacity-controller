package adminview

import (
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"strings"
	"testing"
)

func TestUpgradeHandoffSize(t *testing.T) {
	cfg := admission.Config{Hosts: map[string]admission.Host{}}
	for n := 1; n <= 17; n++ {
		cfg.Hosts[fmt.Sprint(n)] = admission.Host{}
		var gate admission.UpgradeGate
		checkHandoffSize(&gate, cfg)
		if n <= 16 && len(gate.Drain) != 0 || n == 17 && (len(gate.Drain) != 1 || !strings.Contains(gate.Drain[0], "16 hosts")) {
			t.Fatal(n, gate.Drain)
		}
	}
}
