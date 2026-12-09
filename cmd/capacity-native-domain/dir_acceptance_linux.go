//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativedomain"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

var errDirAcceptance = errors.New("guarded dir acceptance inputs do not match the protected allocation and runtime")

type dirAcceptanceConfiguration struct {
	dirObservationConfiguration
	Policy         nativeapi.PolicySpec `json:"policy"`
	Daemon         string               `json:"incusd"`
	Launcher       string               `json:"launcher"`
	RunnerImage    string               `json:"runner_image"`
	ImageByteLimit int64                `json:"image_byte_limit"`
}

type dirAcceptanceReport struct {
	Status     string                                 `json:"status"`
	Policy     string                                 `json:"policy_sha256"`
	Headroom   remotedisktelemetry.GuardedDirHeadroom `json:"headroom"`
	Egress     nativedomain.DirEgressPreflight        `json:"egress"`
	WriteHolds []string                               `json:"write_holds"`
}

func checkDirAcceptance(ctx context.Context, path string, out io.Writer) error {
	var config dirAcceptanceConfiguration
	if err := readDirPublicRecord(path, &config); err != nil {
		return errDirAcceptance
	}
	report, err := inspectDirAcceptance(ctx, config)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(report)
}

func inspectDirAcceptance(ctx context.Context, config dirAcceptanceConfiguration) (dirAcceptanceReport, error) {
	var none dirAcceptanceReport
	a := config.Allocation
	policy, err := nativeapi.NewGuardedDirPolicy(config.Policy)
	pool, found := config.Policy.Pools[a.GARMPoolID]
	if ctx == nil || ctx.Err() != nil || err != nil || !a.Valid() || !a.Staged() ||
		a.NativeProject != "default" || !found || pool.StoragePool != a.NativePool ||
		policy.DomainID() != a.DomainID || policy.Digest() != a.PolicyDigest ||
		policy.Host() != a.Host || policy.Controller() != a.Controller {
		return none, errDirAcceptance
	}
	if err := nativedomain.VerifyPinnedExecutables(ctx, config.Daemon, config.Launcher, config.Policy.NativeSHA256, config.Policy.LauncherSHA256); err != nil {
		return none, errDirAcceptance
	}
	images, err := nativeapi.OpenRunnerImages(ctx, config.Policy, map[string]string{pool.Fingerprint: config.RunnerImage}, config.ImageByteLimit)
	if err != nil {
		return none, errDirAcceptance
	}
	defer images.Close()
	headroom, err := remotedisktelemetry.ProbeGuardedDirAllocation(ctx, a, config.Paths)
	if err != nil {
		return none, err
	}
	egress := nativedomain.InspectDirEgress()
	holds := []string{"independent_storage_exclusion", "independent_generation_fence", "enforced_runner_intake_closure", "installed_owner_qualification"}
	if !egress.ExclusivePathReady {
		holds = append(holds, egress.HoldReason)
	}
	return dirAcceptanceReport{Status: "observation_only", Policy: policy.Digest(), Headroom: headroom, Egress: egress, WriteHolds: holds}, nil
}
