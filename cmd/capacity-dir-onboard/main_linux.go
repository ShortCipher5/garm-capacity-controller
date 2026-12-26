//go:build linux

// capacity-dir-onboard performs repeatable guarded-dir host setup and strictly
// read-only onboarding/coexistence checks. It preserves existing Incus pools
// and boot mounts and leaves any failed, interrupted, or coexistence-conflicted
// host strictly ineligible for shared scaling with zero silent fallback.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const usage = "capacity-dir-onboard check|setup|setup-birth|complete-birth [--apply] CONFIG"

func load(path string, dst *dircustody.OnboardingConfig) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dircustody.ErrHeld
	}
	raw, err := securefiles.Read(path, 65536)
	if err != nil {
		return dircustody.ErrHeld
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var extra any
	if dec.Decode(dst) != nil || dec.Decode(&extra) != io.EOF {
		return dircustody.ErrHeld
	}
	return nil
}

func parseArgs(args []string) (sub string, apply bool, configPath string, ok bool) {
	if len(args) < 2 {
		return "", false, "", false
	}
	sub = args[0]
	switch sub {
	case "check":
		if len(args) != 2 {
			return "", false, "", false
		}
		return sub, false, args[1], true
	case "setup", "setup-birth", "complete-birth":
		if len(args) == 2 {
			return sub, false, args[1], true
		}
		if len(args) == 3 && args[1] == "--apply" {
			return sub, true, args[2], true
		}
		return "", false, "", false
	default:
		return "", false, "", false
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	sub, apply, configPath, ok := parseArgs(args)
	if !ok || ctx.Err() != nil {
		return dircustody.ErrHeld
	}
	if apply && os.Geteuid() != 0 {
		return dircustody.ErrHeld
	}
	var cfg dircustody.OnboardingConfig
	if err := load(configPath, &cfg); err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	if sub == "check" {
		report := dircustody.CheckHostOnboarding(ctx, cfg)
		_ = enc.Encode(report)
		if !report.EligibleForSharedScaling {
			return dircustody.ErrHeld
		}
		return nil
	}
	setup := dircustody.RunRepeatableSetup
	if sub == "setup-birth" {
		setup = dircustody.RunBirthOnlySetup
	} else if sub == "complete-birth" {
		setup = dircustody.CompleteBirthSetup
	}
	res, err := setup(ctx, cfg, apply)
	_ = enc.Encode(res)
	return err
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Println(usage)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
