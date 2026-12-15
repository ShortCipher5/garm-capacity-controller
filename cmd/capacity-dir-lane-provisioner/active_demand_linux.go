//go:build linux

package main

import (
	"bytes"
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// Every host planner needs to see competing demand and all commissioned
// pools. This read-only extension does not change any local allocation,
// ownership, workflow allowlist, release route or provisioning credential.
type fleetDemand struct {
	laneprovision.GarmDemandSource
	config *garmDemandConfig
	reader *garmapi.DemandClient
	extend func([]demandrepair.Repository) (*demandrepair.GitHubClient, error)
}

type demandAdditions struct {
	Providers    []string `json:"providers"`
	Repositories []struct {
		GarmID   string `json:"garm_id"`
		GitHubID int64  `json:"github_id"`
		Owner    string `json:"owner"`
		Name     string `json:"name"`
	} `json:"repositories"`
}

func (f fleetDemand) current() (laneprovision.GarmDemandSource, error) {
	var empty laneprovision.GarmDemandSource
	c := f.config
	raw, err := securefiles.Read(c.AdditionalDemandFile, gatewayrpc.MaximumRequestBytes)
	var add demandAdditions
	if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &add) != nil || add.Providers == nil || add.Repositories == nil || len(c.RepositoryIDs)+len(add.Repositories) > 100 || len(c.Providers)+len(add.Providers) > 1000 {
		return empty, errConfig
	}
	source := f.GarmDemandSource
	source.NumericByGarmRepo = maps.Clone(source.NumericByGarmRepo)
	ids := slices.Clone(c.RepositoryIDs)
	names := map[string]bool{}
	numeric := map[int64]bool{}
	for _, r := range c.GitHub.Repositories {
		names[strings.ToLower(r.Owner+"/"+r.Name)] = true
	}
	for _, id := range source.NumericByGarmRepo {
		numeric[id] = true
	}
	extra := map[string]*demandrepair.GitHubClient{}
	for _, r := range add.Repositories {
		name := strings.ToLower(r.Owner + "/" + r.Name)
		if names[name] || r.GitHubID <= 0 || numeric[r.GitHubID] || source.NumericByGarmRepo[r.GarmID] != 0 {
			return empty, errConfig
		}
		reader, err := f.extend([]demandrepair.Repository{{Host: c.GitHub.Authority, GarmID: r.GarmID, Owner: r.Owner, Name: r.Name}})
		if err != nil {
			return empty, errConfig
		}
		names[name], numeric[r.GitHubID] = true, true
		source.NumericByGarmRepo[r.GarmID] = r.GitHubID
		ids = append(ids, r.GarmID)
		extra[r.GarmID] = reader
	}
	view, err := f.reader.ManagedFleetView(slices.Concat(c.Providers, add.Providers), ids, nil)
	if err != nil {
		return empty, errConfig
	}
	source.Demand = view
	source.Definitions = func(ctx context.Context, repo string, job int64) (int64, error) {
		if reader := extra[repo]; reader != nil {
			return reader.QueuedWorkflowDefinitionID(ctx, repo, job, source.NumericByGarmRepo[repo])
		}
		return f.Definitions(ctx, repo, job)
	}
	if c.History != nil {
		c.History.attach(&source)
	}
	return source, nil
}

func (f fleetDemand) Queued(ctx context.Context) ([]laneprovision.DemandItem, error) {
	source, err := f.current()
	if err != nil {
		return nil, laneprovision.HoldError{Class: "authority_unavailable", Err: err}
	}
	return source.Queued(ctx)
}
