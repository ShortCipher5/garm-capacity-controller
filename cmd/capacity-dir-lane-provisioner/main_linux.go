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
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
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
	CommissionedMarker string                         `json:"commissioned_marker"`
	LaneRoot           string                         `json:"lane_root"`
	MaxAttempts        int                            `json:"max_attempts"`
	DemandFile         string                         `json:"demand_file"`
	PollInterval       time.Duration                  `json:"poll_interval_seconds"`
	Lane               laneprovision.ProductionConfig `json:"lane"`
	Writer             writerConfig                   `json:"writer"`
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
	if !c.EnableLaneProvisioner || c.CommissionedMarker == "" || c.LaneRoot == "" || c.DemandFile == "" ||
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
	demand := laneprovision.DemandFileSource{Path: cfg.DemandFile}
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
			fmt.Printf("lane ready: host=%s group=%s epoch=%d\n", report.Ready.Host, report.Ready.GroupID, report.Ready.Epoch)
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
