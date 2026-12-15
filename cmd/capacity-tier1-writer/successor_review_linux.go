//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"reflect"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// reviewSuccessor compares private files offline. A review is neither signed
// evidence nor a command to modify a file, contact a host or reload a writer.
func reviewSuccessor(fs *flag.FlagSet, args []string, out io.Writer) error {
	before := fs.String("current", "", "current private writer configuration")
	after := fs.String("proposed", "", "separately reviewed candidate configuration")
	report := fs.String("onboarding-report", "", "private output of capacity-dir-onboard check")
	host := fs.String("host", "", "one host under review")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *host == "" {
		return errConfig
	}
	var current, proposed writerServeConfig
	var checks dircustody.OnboardingReport
	hashes := map[string]string{}
	for _, f := range []struct {
		name, path string
		target     any
	}{
		{"current", *before, &current}, {"proposed", *after, &proposed}, {"onboarding", *report, &checks},
	} {
		raw, err := securefiles.Read(f.path, 2<<20)
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), f.target) != nil {
			return fmt.Errorf("cannot read private %s input", f.name)
		}
		hashes[f.name] = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	if err := compareSuccessor(*host, current, proposed, checks); err != nil {
		return err
	}
	return printJSON(out, map[string]any{"host": *host, "sha256": hashes, "state": "scope_compared", "applied": false, "next": "Verify independent evidence, owner decision and service configuration. Recheck hashes before approved maintenance."})
}

func compareSuccessor(host string, current, proposed writerServeConfig, checks dircustody.OnboardingReport) error {
	p := current.GuardedDirRollout
	if p == nil || p.Validate() != nil || proposed.GuardedDirRollout == nil || proposed.GuardedDirRollout.Validate() != nil {
		return errConfig
	}
	h, ok := p.AdmittedHosts[host]
	if !ok || !h.ProspectiveBirth || current.Controller == "" {
		return errors.New("expected a prospective host in the original writer configuration")
	}
	if checks.Host != host || checks.HostMode != h.HostMode || checks.ConfigSHA256 != h.OnboardingConfigSHA256 || !checks.EligibleForSharedScaling || checks.SetupStatus != "completed" || checks.CoexistenceStatus != "verified" || len(checks.MissingItems) != 0 {
		return errors.New("full onboarding report missing or inconsistent with the pinned host")
	}
	required := map[string]bool{"custodian_preflight": true, "exclusion_authority_preflight": true, "generation_fence_preflight": true, "setup_state_completed": true}
	for _, check := range checks.Checks {
		if !check.Passed {
			return errors.New("onboarding check failed")
		}
		delete(required, check.Name)
	}
	if len(required) != 0 {
		return errors.New("incomplete setup or live preflight report")
	}
	templates := 0
	for _, route := range current.GuardedDir {
		if route.Route.Allocation.Host != host || route.RetainedOnly {
			continue
		}
		if !route.LaneTemplateOnly || route.Provider == nil || route.InitialCommissioning == nil {
			return errConfig
		}
		repo := route.RepositoryNumericID
		if repo == 0 {
			repo = route.Provider.RepositoryNumericID
		}
		if p.AuthorizeProspectiveBirth(host, repo, route.Provider.AllowedWorkflowIDs) != nil || proposed.GuardedDirRollout.AuthorizeAdmission(host, repo, route.Provider.AllowedWorkflowIDs) != nil {
			return errors.New("review numeric workflow, repository and full admission scope")
		}
		templates++
	}
	if templates == 0 {
		return errors.New("no applicable birth template")
	}
	// Compare typed configuration without changing either input.
	expected := *p
	expected.AdmittedHosts = maps.Clone(p.AdmittedHosts)
	h.ProspectiveBirth, h.Eligible, h.Commissioned = false, true, true
	expected.AdmittedHosts[host] = h
	current.GuardedDirRollout = &expected
	if !reflect.DeepEqual(current, proposed) {
		return errors.New("proposal changes more than the selected host admission flags")
	}
	return nil
}
