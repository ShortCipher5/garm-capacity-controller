package managedgarm

import (
	"reflect"
	"slices"
	"testing"
)

func TestEnrolledDefinitionRetainsOriginalDNSCommitments(t *testing.T) {
	_, rows := topologyFixture()
	for i, row := range rows {
		// The original GARM retained its explicit DNS server; the controller
		// and ingress had all three DNS arrays absent. Docker can materialize
		// any subset of absent arrays as empty arrays on restart.
		if i == 0 {
			row.HostConfig.Dns = []string{"172.31.248.1"}
		}
		var variants []container
		for mask := 0; mask < 8; mask++ {
			c := row
			fields := []*[]string{&c.HostConfig.Dns, &c.HostConfig.DnsSearch, &c.HostConfig.DnsOptions}
			valid := true
			for bit, field := range fields {
				if mask&(1<<bit) == 0 {
					continue
				}
				if len(*field) != 0 {
					valid = false
					break
				}
				*field = []string{}
			}
			if valid {
				variants = append(variants, c)
			}
		}
		hashes := make(map[string]bool)
		for _, original := range variants {
			want := initialDefinitionHash(original)
			if want == "" || hashes[want] {
				t.Fatal("legacy hash changed or collapsed distinct representations")
			}
			hashes[want] = true
			for _, current := range variants {
				before := current
				before.Mounts = slices.Clone(current.Mounts)
				if !matchesEnrolledDefinition(current, want) || !reflect.DeepEqual(current, before) {
					t.Fatal("equivalent DNS representation rejected or observation mutated")
				}
			}
		}
	}
}

func TestEnrolledDefinitionRejectsActualDrift(t *testing.T) {
	_, rows := topologyFixture()
	for _, row := range rows {
		row.HostConfig.Dns = []string{"172.31.248.1", "172.31.248.2"}
		row.HostConfig.DnsSearch = []string{"example.invalid", "other.invalid"}
		row.HostConfig.DnsOptions = []string{"ndots:1", "timeout:2"}
		want := initialDefinitionHash(row)
		if !matchesEnrolledDefinition(row, want) {
			t.Fatal("exact retained definition rejected")
		}
		for _, tc := range []struct {
			name string
			edit func(*container)
		}{
			{"dns-add", func(c *container) { c.HostConfig.Dns = append(c.HostConfig.Dns, "192.0.2.1") }},
			{"dns-clear", func(c *container) { c.HostConfig.Dns = nil }},
			{"dns-reorder", func(c *container) { c.HostConfig.Dns = []string{"172.31.248.2", "172.31.248.1"} }},
			{"dns-search-replace", func(c *container) { c.HostConfig.DnsSearch = []string{"other.invalid"} }},
			{"dns-search-clear", func(c *container) { c.HostConfig.DnsSearch = []string{} }},
			{"dns-options-change", func(c *container) { c.HostConfig.DnsOptions = []string{"ndots:3", "timeout:2"} }},
			{"dns-options-reorder", func(c *container) { c.HostConfig.DnsOptions = []string{"timeout:2", "ndots:1"} }},
			{"dns-options-clear", func(c *container) { c.HostConfig.DnsOptions = nil }},
			{"env-change", func(c *container) { c.Config.Env = []string{"PATH=/tmp"} }},
			{"image-change", func(c *container) { c.Image = "other" }},
			{"network-mode", func(c *container) { c.HostConfig.NetworkMode = "host" }},
			{"mount-source", func(c *container) { c.Mounts[0].Source += "-drift" }},
			{"mount-rw", func(c *container) { c.Mounts[0].RW = !c.Mounts[0].RW }},
			{"duplicate-mount", func(c *container) { c.Mounts = append(c.Mounts, c.Mounts[0]) }},
			{"privileged", func(c *container) { c.HostConfig.Privileged = true }},
			{"security-opt-change", func(c *container) { c.HostConfig.SecurityOpt = nil }},
			{"other-empty-representation", func(c *container) { c.HostConfig.CapAdd = []string{} }},
			{"entrypoint-empty-representation", func(c *container) { c.Config.Entrypoint = []string{} }},
		} {
			t.Run(tc.name, func(t *testing.T) {
				changed := row
				changed.Mounts = slices.Clone(row.Mounts)
				tc.edit(&changed)
				if matchesEnrolledDefinition(changed, want) {
					t.Fatal("actual definition drift accepted")
				}
			})
		}
		// Changes must still be rejected when an actual restart also
		// normalizes another DNS field.
		row.HostConfig.DnsSearch = nil
		row.HostConfig.DnsOptions = nil
		want = initialDefinitionHash(row)
		for _, edit := range []func(*container){
			func(c *container) { c.HostConfig.DnsSearch = []string{"added.invalid"} },
			func(c *container) { c.HostConfig.DnsOptions = []string{"ndots:5"} },
			func(c *container) { c.HostConfig.CapAdd = []string{} },
			func(c *container) { c.Config.Env = []string{"PATH=/tmp"} },
		} {
			changed := row
			changed.HostConfig.DnsSearch = []string{}
			changed.HostConfig.DnsOptions = []string{}
			edit(&changed)
			if matchesEnrolledDefinition(changed, want) {
				t.Fatal("drift masked by a benign DNS representation change")
			}
		}
		if matchesEnrolledDefinition(row, "") || matchesEnrolledDefinition(row, "invalid") {
			t.Fatal("invalid definition hash accepted")
		}
	}
}
