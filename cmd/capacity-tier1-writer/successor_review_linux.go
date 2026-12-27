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

type successorReview struct {
	Host     string            `json:"host"`
	SHA256   map[string]string `json:"sha256"`
	State    string            `json:"state"`
	Applied  bool              `json:"applied"`
	Next     string            `json:"next"`
	Readback string            `json:"readback,omitempty"`
}

// reviewSuccessor compares private files offline. A review is neither signed
// evidence nor a command to modify a file, contact a host or reload a writer.
func reviewSuccessor(fs *flag.FlagSet, args []string, out io.Writer) error {
	before := fs.String("current", "", "current private writer configuration")
	after := fs.String("proposed", "", "separately reviewed candidate configuration")
	report := fs.String("onboarding-report", "", "private output of capacity-dir-onboard check")
	host := fs.String("host", "", "one host under review")
	decision := fs.String("decision-record", "", "private independent decision record to fingerprint only")
	prior := fs.String("resume-review", "", "previously saved private comparison")
	copyPath := fs.String("config-copy", "", "offline configuration copy for readback against a saved review")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *host == "" || *copyPath != "" && *prior == "" {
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
	// Bind an optional external record by content. Its validity, meaning,
	// signatory and expiry are independently checked by the owner.
	if *decision != "" {
		raw, err := securefiles.Read(*decision, 2<<20)
		if err != nil || len(bytes.TrimSpace(raw)) == 0 {
			return errors.New("cannot fingerprint private decision record")
		}
		hashes["decision"] = fmt.Sprintf("%x", sha256.Sum256(raw))
	}
	result := successorReview{Host: *host, SHA256: hashes, State: "scope_compared", Next: "Verify independent evidence, owner decision and service configuration. Recheck hashes before approved maintenance."}
	if *prior != "" {
		raw, err := securefiles.Read(*prior, 8192)
		var saved successorReview
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &saved) != nil || saved.Applied || saved.State != result.State || saved.Host != result.Host || !maps.Equal(saved.SHA256, hashes) {
			return errors.New("saved review or inputs changed. Compare the original scope again")
		}
		if *copyPath != "" {
			raw, err := securefiles.Read(*copyPath, 2<<20)
			if err != nil {
				return errors.New("cannot read private configuration copy")
			}
			switch fmt.Sprintf("%x", sha256.Sum256(raw)) {
			case hashes["current"]:
				result.Readback = "original_file"
				result.Next = "Original file observed. Verify any pending maintenance and approval before proceeding."
			case hashes["proposed"]:
				result.Readback = "proposed_file"
				result.Next = "Proposal already present in this copy. Verify writer revision, rollout and fresh inventory independently before resuming. Do not repeat the write."
			default:
				return errors.New("configuration copy differs from both reviewed versions. Stop and reconcile the intervening change")
			}
		}
	}
	return printJSON(out, result)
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
	required := map[string]bool{"custodian_preflight": true, "exclusion_authority_preflight": true, "generation_fence_preflight": true, "setup_state_completed": true, "matching_role_preflights": true}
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
