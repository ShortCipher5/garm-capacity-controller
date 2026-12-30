//go:build linux

// capacity-dir-lane-provisioner is the host-side unattended-replenishment
// reconciler (#916). It observes stock GARM for admitted,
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
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandrepair"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/lanebirth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/laneprovision"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

const usage = "capacity-dir-lane-provisioner check|run CONFIG"

var errConfig = errors.New("invalid lane provisioner configuration")

type configuration struct {
	// EnableLaneProvisioner is the default-off gate. The provisioner refuses
	// to run without it, even with a fully rendered config.
	EnableLaneProvisioner bool `json:"enable_lane_provisioner"`
	// CommissionedMarker must exist before any lane is driven: installed
	// qualification under #907 is an operator decision, not a CI result.
	CommissionedMarker string `json:"commissioned_marker"`
	HostBirthSocket    string `json:"host_birth_socket"`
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
	History              *decisionHistory     `json:"decision_history,omitempty"`
	AdditionalDemandFile string               `json:"additional_demand_file,omitempty"`
	Endpoint             string               `json:"endpoint"`
	Token                string               `json:"token_file,omitempty"`
	ManagedProxy         bool                 `json:"managed_proxy,omitempty"`
	ProxyServerKeyPin    string               `json:"proxy_server_key_pin,omitempty"`
	TLS                  securefiles.TLSFiles `json:"tls"`
	Providers            []string             `json:"providers"`
	RepositoryIDs        []string             `json:"repository_ids"`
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

func (c configuration) validateWiring() error {
	if !filepath.IsAbs(c.HostBirthSocket) || filepath.Clean(c.HostBirthSocket) != c.HostBirthSocket || c.PollInterval < 1 || c.PollInterval > 86400 || c.CommissionedMarker == "" || c.LaneRoot == "" || len(c.Lane.Hosts) != 1 ||
		(c.DemandFile == "") == (c.DemandGarm == nil) ||
		c.Writer.Endpoint == "" || len(c.Writer.ServerLeafFingerprint) != 64 || c.Lane.Validate() != nil {
		return errConfig
	}
	if gd := c.DemandGarm; gd != nil {
		gh := gd.GitHub
		if path := gd.AdditionalDemandFile; path != "" && (!gd.ManagedProxy || !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/") {
			return errConfig
		}
		if gh == nil || gd.ManagedProxy != (gd.Token == "") || gd.ManagedProxy != (gd.ProxyServerKeyPin != "") || gd.Endpoint == "" || len(gd.Providers) == 0 || len(gd.RepositoryIDs) == 0 ||
			len(c.Lane.AllowedRepositories[gd.GroupID]) == 0 || gh.Authority == "" || gh.Endpoint == "" || gh.Reference == "" || gh.TokenFile == "" ||
			len(gh.Repositories) != len(gd.RepositoryIDs) {
			return errConfig
		}
		ids := map[string]bool{}
		for _, r := range gh.Repositories {
			if r.GarmID == "" || r.Owner == "" || r.Name == "" || ids[r.GarmID] {
				return errConfig
			}
			ids[r.GarmID] = true
		}
		for _, id := range gd.RepositoryIDs {
			if !ids[id] {
				return errConfig
			}
			delete(ids, id)
		}
		for _, id := range c.Lane.AllowedRepositories[gd.GroupID] {
			if !slices.Contains(gd.RepositoryIDs, c.Lane.RepositoryIDs[id]) {
				return errConfig
			}
		}
	}
	return nil
}

func (c configuration) validate() error {
	if !c.EnableLaneProvisioner || c.validateWiring() != nil {
		return errConfig
	}
	st, err := os.Lstat(c.CommissionedMarker)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		return errConfig
	}
	return nil
}

func run(ctx context.Context, cfg configuration, checkOnly bool) error {
	if err := cfg.validateWiring(); err != nil {
		return err
	}
	if !checkOnly {
		if os.Geteuid() == 0 {
			return errors.New("lane provisioner requires its enrolled unprivileged service uid")
		}
		if err := cfg.validate(); err != nil {
			return err
		}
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

	var provisioner *laneprovision.Provisioner
	prior := func(key laneprovision.LaneKey) (string, error) {
		if provisioner == nil {
			return "", laneprovision.ErrHeld
		}
		return provisioner.SealedAllocationDigest(key)
	}
	if gd := cfg.DemandGarm; gd != nil {
		garmTLS, err := securefiles.LoadTLS(gd.TLS)
		if err != nil {
			return err
		}
		var garmDemand *garmapi.DemandClient
		if gd.ManagedProxy {
			garmDemand, err = garmapi.NewManagedDemand(gd.Endpoint, gd.ProxyServerKeyPin, cfg.Lane.Controller, garmTLS, gd.Providers, gd.RepositoryIDs)
		} else {
			tokenRaw, errRead := securefiles.Read(gd.Token, 4096)
			if errRead != nil {
				return errRead
			}
			garmDemand, err = garmapi.NewDemand(gd.Endpoint, strings.TrimSpace(string(tokenRaw)), garmTLS, gd.Providers, gd.RepositoryIDs)
		}
		if err != nil {
			return err
		}
		defer garmDemand.Close()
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
		resolve := func(ctx context.Context, ref string) (string, error) {
			raw, err := securefiles.Read(gh.TokenFile, 4096)
			if err != nil {
				return "", err
			}
			return strings.TrimSpace(string(raw)), nil
		}
		var ghClient *demandrepair.GitHubClient
		var extend func([]demandrepair.Repository) (*demandrepair.GitHubClient, error)
		if gd.AdditionalDemandFile != "" {
			ghClient, extend, err = demandrepair.NewFleetJobGitHub(gh.Endpoint, gh.Authority, gh.Reference, resolve, ghTLS, repos)
		} else {
			ghClient, err = demandrepair.NewGitHub(gh.Endpoint, gh.Authority, gh.Reference, resolve, ghTLS, repos)
		}
		if err != nil {
			return err
		}
		defer ghClient.Close()
		if checkOnly {
			token, err := securefiles.Read(gh.TokenFile, 4096)
			if err != nil || strings.TrimSpace(string(token)) == "" {
				return errConfig
			}
			clear(token)
		}
		baseDemand := laneprovision.GarmDemandSource{
			Demand: garmDemand, Planning: writer, Status: writer, Select: brokerinput.SelectStockLane,
			GroupID: gd.GroupID, NumericByGarmRepo: numericByGarm,
			Definitions: func(ctx context.Context, garmID string, job int64) (int64, error) {
				return ghClient.QueuedWorkflowDefinitionID(ctx, garmID, job, numericByGarm[garmID])
			},
			ReadyLanes: func(ctx context.Context) ([]laneprovision.ReadyLaneBinding, error) {
				if provisioner == nil {
					return nil, nil
				}
				return provisioner.ReadyLaneBindings(ctx)
			},
		}
		if gd.History != nil {
			closeHistory, err := gd.History.open()
			if err != nil {
				return err
			}
			defer closeHistory()
			gd.History.attach(&baseDemand)
		}
		demand = baseDemand
		if extend != nil {
			fleet := fleetDemand{baseDemand, gd, garmDemand, extend}
			if _, err := fleet.current(); err != nil {
				return err
			}
			demand = fleet
		}
	}
	effects, err := laneprovision.NewProductionEffects(cfg.Lane, writer, demand, func(ctx context.Context, spec dircustody.AllocateSpec) (dircustody.AllocationResult, error) {
		return lanebirth.Allocate(ctx, cfg.HostBirthSocket, spec)
	}, prior)
	if err != nil {
		return err
	}
	effects.HostReadiness = func(ctx context.Context) error { return lanebirth.Ready(ctx, cfg.HostBirthSocket) }
	if checkOnly {
		return nil
	}
	provisioner, err = laneprovision.NewProvisioner(cfg.LaneRoot, effects, cfg.MaxAttempts)
	if err != nil {
		return err
	}
	ticker := time.NewTicker(cfg.PollInterval * time.Second)
	defer ticker.Stop()
	for {
		report, err := provisioner.DriveDemand(ctx, cfg.Lane, demand)
		if err != nil && ctx.Err() == nil {
			fmt.Fprintf(os.Stderr, "lane drive held: class=%s error=%v\n", laneprovision.Classify(err), err)
		}
		if report.Ready != nil {
			fmt.Printf("lane ready: host=%s epoch=%d\n", report.Ready.Host, report.Ready.Epoch)
		}
		for _, exhausted := range report.Exhausted {
			cause := exhausted.Failure
			if cause == "" {
				cause = "unavailable"
			}
			fmt.Printf("lane retry budget exhausted: lane=%s host=%q epoch=%d phase=%q attempts=%d last_failure=%q reconcile original with writer before retry\n", exhausted.LaneID, exhausted.Host, exhausted.Epoch, exhausted.Phase, exhausted.Attempts, cause)
		}
		for _, hold := range report.LaneHolds {
			host, reason := hold.Key.Host, hold.Reason
			if reason == laneprovision.SuccessorAdmissionRequired {
				fmt.Printf("lane hold: host=%s reason=%s pool=%q epoch=%d first-runner approval only. Review onboarding and independent full host approval in writer rollout. Preserve the original journal.\n", host, reason, hold.Key.Pool, hold.Key.Epoch)
				continue
			}
			fmt.Printf("lane hold: host=%s reason=%s pool=%q epoch=%d\n", host, reason, hold.Key.Pool, hold.Key.Epoch)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
		}
	}
}

func main() {
	if len(os.Args) == 4 && os.Args[1] == "check-renewal-github" {
		raw, e := securefiles.Read(os.Args[2], admission.PostTerminalProofMaxBytes)
		var plan admission.DIRRenewalPlan
		if e != nil || gatewayrpc.DecodePrivateEvidence(bytes.NewReader(raw), &plan, admission.PostTerminalProofMaxBytes) != nil || !plan.VerifyGitHubTransportInstalled(os.Args[3], time.Now().UTC()) {
			fmt.Fprintln(os.Stderr, "reviewed GitHub transport public installation mismatch")
			os.Exit(2)
		}
		fmt.Println("Reviewed GitHub transport public installation matches", plan.Digest())
		return
	}

	if len(os.Args) != 3 || os.Args[1] != "run" && os.Args[1] != "check" {
		fmt.Fprintln(os.Stderr, usage)
		os.Exit(2)
	}
	checkOnly := os.Args[1] == "check"
	if !checkOnly && managedgarm.ValidateSupervisorFilePath(os.Args[2]) != nil {
		fmt.Fprintln(os.Stderr, errConfig)
		os.Exit(2)
	}
	var cfg configuration
	if err := load(os.Args[2], &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	if os.Args[1] == "check" {
		if err := run(context.Background(), cfg, true); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		fmt.Println("Lane configuration valid")
		return
	}
	if !cfg.EnableLaneProvisioner {
		fmt.Fprintln(os.Stderr, "lane provisioner is default-off: set enable_lane_provisioner after installed qualification")
		os.Exit(1)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, cfg, false); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
