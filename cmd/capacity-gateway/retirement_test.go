package main

import (
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
)

func TestRetirementRequiresSeparateExplicitConfiguration(t *testing.T) {
	pools := map[string]gateway.PoolPolicy{"pool-a": {}}
	good := configuration{EnableRetirement: true, Pools: pools, Retirement: &retirementConfiguration{OneJobEphemeralPools: []string{"pool-a"}}}
	if validateRetirement(good) != nil {
		t.Fatal("valid retirement configuration refused")
	}
	for _, change := range []func(*configuration){
		func(c *configuration) { c.EnableRetirement = false },
		func(c *configuration) { c.Retirement = nil },
		func(c *configuration) {
			c.Retirement = &retirementConfiguration{OneJobEphemeralPools: []string{"pool-unknown"}}
		},
		func(c *configuration) { c.Retirement = &retirementConfiguration{OneJobEphemeralPools: []string{""}} },
	} {
		c := good
		change(&c)
		if validateRetirement(c) == nil {
			t.Fatal("invalid retirement configuration accepted")
		}
	}
	// A flag without configuration, or configuration without the flag, is refused.
	if validateRetirement(configuration{EnableRetirement: true, Pools: pools}) == nil {
		t.Fatal("flag without configuration accepted")
	}
}

func TestBuildRetirementSourceIsOptInOnly(t *testing.T) {
	source, err := buildRetirementSource(configuration{}, nil)
	if source != nil || err != nil {
		t.Fatal("implicit retirement source constructed")
	}
	if _, err := buildRetirementSource(configuration{EnableRetirement: true}, nil); err == nil {
		t.Fatal("flag without configuration built a source")
	}
}
