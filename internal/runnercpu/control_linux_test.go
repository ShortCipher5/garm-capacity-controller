package runnercpu

import (
	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
	"strings"
	"testing"
	"time"
)

type fakeCPU struct{ Reading }

func (b *fakeCPU) read() (Reading, error) { return b.Reading, nil }
func (b *fakeCPU) write(from, to int64) error {
	if b.Limit != from {
		return ErrBoundary
	}
	b.Limit = to
	return nil
}

func TestRollingWarningDoesNotPermitBurst(t *testing.T) {
	for _, warning := range []int64{0, 3000} {
		a := Approval{Boot: strings.Repeat("a", 64), Boundary: 1, Services: map[string]uint64{"runner": 1}, Ceiling: 1000, Floor: 10, Step: 1000,
			Policy: pressurepolicy.FairUse{Mode: "enforce", Preferred: 2000, Burst: 60, Warning: warning, Windows: []pressurepolicy.CPUWindow{{Minutes: 5, Limit: 5000}}}}
		b := &fakeCPU{Reading{Limit: 1000}}
		j := journal{}
		c := pressurepolicy.Counter{Boot: a.Boot, At: 1000, Online: 1}
		for i := 0; i <= 13; i++ {
			usage := uint64(15)
			if i == 11 || i == 12 {
				usage = 25
			}
			c.At += 30000
			c.Ticks[0] += usage
			c.Ticks[3] += 100 - usage
			b.Usage += int64(usage) * 300000
			r, err := a.cycle(time.UnixMilli(c.At), c, b, &j, func(journal) error { return nil })
			if err != nil {
				t.Fatal(i, err)
			}
			if i == 10 && r.Applied != 200 || i == 11 && r.Applied <= 200 || i == 12 && r.Applied != a.Floor || i == 13 && r.Applied != 200 {
				t.Fatalf("warning=%d cycle=%d applied=%d", warning, i, r.Applied)
			}
		}
	}
}
