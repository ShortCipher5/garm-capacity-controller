//go:build linux

package main

import "testing"

func garmConfig(group string, withGitHub bool) configuration {
	cfg := configuration{
		EnableLaneProvisioner: true,
		CommissionedMarker:    "/nonexistent-marker",
		LaneRoot:              "/lanes",
		DemandGarm: &garmDemandConfig{
			GroupID: group,
		},
	}
	if withGitHub {
		cfg.DemandGarm.GitHub = &githubLookupConfig{
			Endpoint:  "https://api.github.example",
			Authority: "github.example",
			Reference: "ref",
			TokenFile: "/token",
			Repositories: []githubRepoConfig{
				{GarmID: "11111111-1111-4111-8111-111111111111", Owner: "o", Name: "r"},
			},
		}
	}
	cfg.Lane.AllowedRepositories = map[string][]int64{
		"88888888-8888-4888-8888-888888888888": {101},
	}
	cfg.Lane.Controller = "c"
	cfg.Lane.Hosts = nil
	return cfg
}

func TestValidateRejectsBadGarmDemandConfig(t *testing.T) {
	if err := garmConfig("", true).validate(); err == nil {
		t.Fatal("empty group accepted")
	}
	if err := garmConfig("99999999-9999-4999-8999-999999999999", true).validate(); err == nil {
		t.Fatal("unapproved group accepted")
	}
	if err := garmConfig("88888888-8888-4888-8888-888888888888", false).validate(); err == nil {
		t.Fatal("missing github lookup accepted")
	}
	cfg := garmConfig("88888888-8888-4888-8888-888888888888", true)
	cfg.DemandGarm.GitHub.Repositories[0].Owner = ""
	if err := cfg.validate(); err == nil {
		t.Fatal("incomplete repository mapping accepted")
	}
}
