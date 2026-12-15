package jobcounters

import (
	"os"
	"testing"
)

func TestParseRiskCountersDistinguishesZeroFromUnavailable(t *testing.T) {
	files := map[string]string{
		"cpu.stat":      "usage_usec 100\nnr_throttled 2\nthrottled_usec 1500\n",
		"memory.events": "low 0\nhigh 0\nmax 0\noom 1\noom_kill 0\n",
	}
	got, err := parseRiskCounters(t.Context(), func(k string) (string, error) { return files[k], nil })
	if err != nil || got.ThrottledNanos == nil || *got.ThrottledNanos != 1_500_000 || got.OOMKills == nil || *got.OOMKills != 0 {
		t.Fatalf("risk counters lost or zero misread: %+v, %v", got, err)
	}

	got, err = parseRiskCounters(t.Context(), func(k string) (string, error) {
		if k == "memory.events" {
			return "low 0\n", nil
		}
		return "usage_usec 100\n", nil
	})
	if err != nil || got.ThrottledNanos != nil || got.OOMKills != nil {
		t.Fatalf("missing risk fields must stay unavailable: %+v, %v", got, err)
	}

	for name, data := range map[string]string{
		"duplicate throttle": "throttled_usec 1\nthrottled_usec 2\n",
		"negative throttle":  "throttled_usec -1\n",
		"overflow throttle":  "throttled_usec 18446744073709552\n",
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := parseRiskCounters(t.Context(), func(string) (string, error) { return data, nil }); err == nil {
				t.Fatal("malformed cpu.stat accepted")
			}
		})
	}
	if _, err := parseRiskCounters(t.Context(), func(k string) (string, error) {
		if k == "memory.events" {
			return "oom_kill 1\noom_kill 2\n", nil
		}
		return "", nil
	}); err == nil {
		t.Fatal("duplicate oom_kill accepted")
	}
}

func TestGuestRiskRejectsOrdinaryDirectory(t *testing.T) {
	d := t.TempDir() + "/payload"
	if err := os.Mkdir(d, 0700); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := ReadGuestRisk(t.Context(), f, 1); err == nil {
		t.Fatal("accepted unrelated directory")
	}
}
