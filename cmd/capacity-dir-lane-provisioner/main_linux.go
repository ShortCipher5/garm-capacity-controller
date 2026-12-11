//go:build linux

// capacity-dir-lane-provisioner is the host-side unattended-replenishment
// reconciler (#916). It polls the operator's demand file for admitted,
// approved queued demand, reserves and stages one exact original per shared
// group slot, enrolls the fresh generation and attaches the lane through the
// writer's runtime lane-attach RPC, then hands the lane to the existing
// writer admission. It is default-off: without enable_lane_provisioner in a
// root-only config it refuses to run, and every gate (numeric allowlists,
// onboarding markers, pause/drain) is enforced before any effect.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

const usage = "capacity-dir-lane-provisioner run CONFIG"

var errConfig = errors.New("invalid lane provisioner configuration")

type configuration struct {
	// EnableLaneProvisioner is the default-off gate. The provisioner refuses
	// to run without it, even with a fully rendered config.
	EnableLaneProvisioner bool `json:"enable_lane_provisioner"`
	// CommissionedMarker must exist before any lane is driven: installed
	// qualification under #907 is an operator decision, not a CI result.
	CommissionedMarker string `json:"commissioned_marker"`
	LaneRoot           string `json:"lane_root"`
	MaxAttempts        int    `json:"max_attempts"`
	DemandFile         string `json:"demand_file"`
	// DemandGarm, when set, replaces the operator demand file with observed
	// GARM queued demand (the same source the grant cycle uses).
	DemandGarm   *garmDemandConfig              `json:"demand_garm,omitempty"`
	PollInterval time.Duration                  `json:"poll_interval_seconds"`
	Lane         laneprovision.ProductionConfig `json:"lane"`
	Writer       writerConfig                   `json:"writer"`
}

type garmDemandConfig struct {
	Endpoint      string               `json:"endpoint"`
	Token         string               `json:"token_file"`
	TLS           securefiles.TLSFiles `json:"tls"`
	Providers     []string             `json:"providers"`
	RepositoryIDs []string             `json:"repository_ids"`
	// GroupID is the approved shared-cap group this daemon serves; it must
	// be present in lane.allowed_repositories.
	GroupID string `json:"group_id"`
	// GitHub resolves workflow definition IDs for observed queued jobs
	// (GitHub Actions is the workflow-definition authority).
	GitHub *githubLookupConfig `json:"github,omitempty"`
}

type githubLookupConfig struct {
	Endpoint     string               `json:"endpoint"`
	Authority    string               `json:"authority"`
	Reference    string               `json:"reference"`
	TokenFile    string               `json:"token_file"`
	TLS          securefiles.TLSFiles `json:"tls"`
	Repositories []githubRepoConfig   `json:"repositories"`
}

type githubRepoConfig struct {
	GarmID string `json:"garm_id"`
	Owner  string `json:"owner"`
	Name   string `json:"name"`
}

type writerConfig struct {
	Endpoint              string               `json:"endpoint"`
	ServerLeafFingerprint string               `json:"server_leaf_fingerprint"`
	TLS                   securefiles.TLSFiles `json:"tls"`
}

func load(path string, dst *configuration) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return errConfig
	}
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return errConfig
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(dst) != nil || dec.Decode(&extra) != io.EOF {
		return errConfig
	}
	if dst.PollInterval < 5 {
		dst.PollInterval = 30
	}
	if dst.MaxAttempts < 1 {
		dst.MaxAttempts = 3
	}
	return nil
}

func (c configuration) validate() error {
	if !c.EnableLaneProvisioner || c.CommissionedMarker == "" || c.LaneRoot == "" ||
		(c.DemandFile == "" && c.DemandGarm == nil) ||
		c.Writer.Endpoint == "" || len(c.Writer.ServerLeafFingerprint) != 64 {
		return errConfig
	}
	if _, err := os.Stat(c.CommissionedMarker); err != nil {
		return fmt.Errorf("commissioned marker unavailable: %w", err)
	}
	return c.Lane.Validate()
}

func run(ctx context.Context, cfg configuration) error {
	if err := cfg.validate(); err != nil {
		return err
	}
	writerTLS, err := securefiles.LoadTLS(cfg.Writer.TLS)
	if err != nil {
		return err
	}
	writer, err := tier1writer.NewClient(tier1writer.ClientConfig{
		Endpoint:              cfg.Writer.Endpoint,
		ServerLeafFingerprint: cfg.Writer.ServerLeafFingerprint,
	}, writerTLS)
	if err != nil {
		return err
	}
	defer writer.Close()
	var demand laneprovision.DemandSource = laneprovision.DemandFileSource{Path: cfg.DemandFile}
	var retained laneprovision.RetainedReleaseReader = writer
	definitions := func(ctx context.Context, garmRepoID string, jobID int64) (int64, error) {
		return 0, errors.New("workflow definition resolution is not configured")
	}
	allocate := func(ctx context.Context, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
		return dircustody.AllocateStorage(ctx, spec)
	}
	var provisioner *laneprovision.Provisioner
	prior := func(key laneprovision.LaneKey) (string, error) {
		if provisioner == nil {
			return "", laneprovision.ErrHeld
		}
		return provisioner.SealedAllocationDigest(key)
	}
	if gd := cfg.DemandGarm; gd != nil {
		tokenRaw, err := securefiles.Read(gd.Token, 4096)
		if err != nil {
			return err
		}
		garmTLS, err := securefiles.LoadTLS(gd.TLS)
		if err != nil {
			return err
		}
		garmDemand, err := garmapi.NewDemand(gd.Endpoint, strings.TrimSpace(string(tokenRaw)), garmTLS, gd.Providers, gd.RepositoryIDs)
		if err != nil {
			return err
		}
		numericByGarm := map[string]int64{}
		for numeric, garmID := range cfg.Lane.RepositoryIDs {
			numericByGarm[garmID] = numeric
		}
		gh := gd.GitHub
		ghTLS, err := securefiles.LoadTLS(gh.TLS)
		if err != nil {
			return err
		}
		repos := make([]demandrepair.Repository, 0, len(gh.Repositories))
		for _, r := range gh.Repositories {
			if r.GarmID == "" || r.Owner == "" || r.Name == "" {
				return fmt.Errorf("demand_garm.github.repositories entries need garm_id, owner and name")
			}
			repos = append(repos, demandrepair.Repository{GarmID: r.GarmID, Host: gh.Authority, Owner: r.Owner, Name: r.Name})
		}
		ghClient, err := demandrepair.NewGitHub(gh.Endpoint, gh.Authority, gh.Reference, func(ctx context.Context, ref string) (string, error) {
			raw, err := securefiles.Read(gh.TokenFile, 4096)
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(raw)), nil
		}, ghTLS, repos)
		if err != nil {
			return err
		}
		defer ghClient.Close()
		definitions = ghClient.WorkflowDefinitionID
		demand = laneprovision.GarmDemandSource{
			Demand: garmDemand, Planning: writer, Retained: retained,
			GroupID: gd.GroupID, NumericByGarmRepo: numericByGarm,
			Definitions: definitions,
			ReadyLanes: func(ctx context.Context) ([]laneprovision.ReadyLaneBinding, error) {
				if provisioner == nil {
					return nil, nil
				}
				return provisioner.ReadyLaneBindings(ctx)
			},
		}
	}
	effects, err := laneprovision.NewProductionEffects(cfg.Lane, writer, demand, allocate, prior)
	if err != nil {
		return err
	}
	provisioner, err = laneprovision.NewProvisioner(cfg.LaneRoot, effects, cfg.MaxAttempts)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.PollInterval * time.Second)
	defer ticker.Stop()
	for {
		report, err := provisioner.DriveDemand(ctx, cfg.Lane, demand)
		if err != nil && !errors.Is(err, laneprovision.ErrHeld) {
			fmt.Fprintf(os.Stderr, "lane drive: %v\n", err)
		}
		if report.Ready != nil {
			_ = retained
		}
		for host, reason := range report.Holds {
			fmt.Printf("lane hold: host=%s reason=%s\n", host, reason)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func main() {
	if len(os.Args) != 3 || os.Args[1] != "run" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	var cfg configuration
	if err := load(os.Args[2], &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if !cfg.EnableLaneProvisioner {
		fmt.Fprintln(os.Stderr, "lane provisioner is default-off: set enable_lane_provisioner after installed qualification")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
