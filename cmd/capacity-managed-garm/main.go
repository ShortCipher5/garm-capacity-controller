package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func run(args []string) error {
	if len(args) != 2 {
		return managedgarm.ErrBoundary
	}
	if managedgarm.ValidateSupervisorFilePath(args[1]) != nil {
		return managedgarm.ErrBoundary
	}
	limit := int64(16384)
	if args[0] == "inspect-post-terminal-upstream-trust" || args[0] == "inspect-post-terminal-dormant-reader" || args[0] == "serve-post-terminal-dormant-reader" || args[0] == "inspect-post-terminal-dormant-boot" || args[0] == "commission-post-terminal-dormant-firewall" {
		limit = admission.PostTerminalProofMaxBytes
	}
	b, e := securefiles.Read(args[1], limit)
	if e != nil {
		return managedgarm.ErrBoundary
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	switch args[0] {
	case "prepare":
		var p managedgarm.Preparation
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		return managedgarm.Prepare(p)
	case "bootstrap":
		var p managedgarm.Specification
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		return managedgarm.Bootstrap(context.Background(), p)
	case "inspect-gateway-successor", "replace-gateway-successor", "abort-gateway-successor", "inspect-gateway-successor-terminal", "inspect-gateway-successor-recovery", "recover-gateway-successor":
		var plan managedgarm.GatewaySuccessorPlan
		if gatewayrpc.Decode(bytes.NewReader(b), &plan) != nil {
			return managedgarm.ErrBoundary
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		var raw []byte
		var err error
		switch args[0] {
		case "abort-gateway-successor":
			raw, err = managedgarm.AbortGatewaySuccessor(ctx, plan)
		case "inspect-gateway-successor-terminal":
			raw, err = managedgarm.InspectGatewaySuccessorTerminal(ctx, plan)
		case "inspect-gateway-successor-recovery", "recover-gateway-successor":
			raw, err = managedgarm.RecoverGatewaySuccessor(ctx, plan, args[0] == "inspect-gateway-successor-recovery")
		default:
			raw, err = managedgarm.ReplaceGatewaySuccessor(ctx, plan, args[0] == "inspect-gateway-successor")
		}
		if err == nil {
			fmt.Println(string(raw))
		}
		return err
	case "inspect-post-terminal-upstream-trust":
		var input managedgarm.PostTerminalUpstreamInspection
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(b), &input, admission.PostTerminalProofMaxBytes) != nil {
			return managedgarm.ErrBoundary
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		raw, e := managedgarm.InspectPostTerminalUpstreamTrust(ctx, input)
		if e == nil {
			fmt.Println(string(raw))
		}
		return e
	case "inspect-post-terminal-dormant-reader", "serve-post-terminal-dormant-reader", "inspect-post-terminal-dormant-boot", "commission-post-terminal-dormant-firewall":
		var cfg managedgarm.PostTerminalDormantReaderConfig
		if gatewayrpc.DecodePrivateEvidence(bytes.NewReader(b), &cfg, admission.PostTerminalProofMaxBytes) != nil {
			return managedgarm.ErrBoundary
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		switch args[0] {
		case "serve-post-terminal-dormant-reader":
			return managedgarm.ServePostTerminalDormantReader(ctx, cfg)
		case "commission-post-terminal-dormant-firewall":
			return managedgarm.CommissionPostTerminalDormantFirewall(ctx, cfg)
		case "inspect-post-terminal-dormant-boot":
			pin, e := managedgarm.InspectPostTerminalDormantBoot(ctx, cfg)
			if e == nil {
				fmt.Println(pin)
			}
			return e
		}
		generation, e := managedgarm.InspectPostTerminalDormantReader(ctx, cfg)
		if e == nil {
			fmt.Println(generation)
		}
		return e
	case "inspect-post-terminal-managed-evidence":
		var plan managedgarm.EnrolledControllerPlan
		if gatewayrpc.Decode(bytes.NewReader(b), &plan) != nil {
			return managedgarm.ErrBoundary
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		raw, e := managedgarm.InspectPostTerminalManagedEvidence(ctx, plan)
		if e == nil {
			fmt.Println(string(raw))
		}
		return e
	case "inspect-enrolled-controller", "resume-enrolled-controller", "enable-enrolled-pools":
		var plan managedgarm.EnrolledControllerPlan
		inspect := args[0] == "inspect-enrolled-controller"
		if gatewayrpc.Decode(bytes.NewReader(b), &plan) != nil || !inspect && plan.Enable != (args[0] == "enable-enrolled-pools") {
			return managedgarm.ErrBoundary
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		raw, err := managedgarm.ContinueEnrolledController(ctx, plan, inspect)
		if err == nil && inspect {
			fmt.Println(string(raw))
		}
		return err
	case "enroll-reviewed-disabled-pools", "enable-reviewed-pools":
		var p managedgarm.PoolEnrollment
		if gatewayrpc.Decode(bytes.NewReader(b), &p) != nil {
			return managedgarm.ErrBoundary
		}
		runPools := managedgarm.EnrollReviewedDisabledPools
		if args[0] == "enable-reviewed-pools" {
			runPools = managedgarm.EnableReviewedPools
		}
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
		defer cancel()
		ids, err := runPools(ctx, p)
		if err == nil {
			fmt.Printf("verified pools A %s B %s\n", ids[0], ids[1])
		}
		return err
	case "enroll-reviewed-credential":
		return runCredentialEnrollment(b)
	case "enroll-reviewed-repositories":
		return runRepositoryEnrollment(b)
	case "prepare-initial-provider-stage", "inspect-initial-provider-stage", "install-initial-providers", "resume-initial-providers":
		var p managedgarm.InitialProviderTransitionConfig
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		if args[0] == "inspect-initial-provider-stage" {
			return managedgarm.InspectInitialProviderStage(context.Background(), p)
		}
		if args[0] == "prepare-initial-provider-stage" {
			return managedgarm.PrepareInitialProviderStage(context.Background(), p)
		}
		if args[0] == "resume-initial-providers" {
			return managedgarm.ResumeInitialProviders(context.Background(), p)
		}
		return managedgarm.InstallInitialProviders(context.Background(), p)
	case "inspect-initial-controller-url-generation", "inspect-current-controller-url-generation":
		var p managedgarm.InitialControllerURLObservationConfig
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		inspect := managedgarm.InspectInitialControllerURLGeneration
		if args[0] == "inspect-current-controller-url-generation" {
			inspect = managedgarm.InspectCurrentControllerURLGeneration
		}
		raw, err := inspect(context.Background(), p)
		if err == nil {
			fmt.Println(string(raw))
		}
		return err
	case "commission-initial-controller-urls":
		var p managedgarm.InitialControllerURLCommissioning
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		return managedgarm.CommissionInitialControllerURLs(context.Background(), p)
	case "inspect-initial-stock":
		var p managedgarm.Specification
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		if err := managedgarm.InspectInitialStock(context.Background(), p); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return err
		}
		return nil
	case "inspect-provider":
		var p struct {
			Boundary    managedgarm.Specification
			Profiles    managedgarm.ProviderProfileConfiguration
			Executables managedgarm.ProviderPathPins
		}
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		session, err := managedgarm.OpenSession(context.Background(), p.Boundary)
		if err != nil {
			return err
		}
		defer session.Close()
		_, err = managedgarm.NewProviderPathObserver(context.Background(), session, p.Profiles, p.Executables)
		return err
	case "inspect-restart-history":
		var p managedgarm.Specification
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		state, err := managedgarm.InspectRestartHistory(p)
		if err == nil {
			fmt.Println(state)
		}
		return err
	case "inspect":
		var p managedgarm.Specification
		if d.Decode(&p) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		_, e := managedgarm.Observe(context.Background(), p)
		return e
	default:
		return managedgarm.ErrBoundary
	}
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		if diagnostic := managedgarm.InitialProviderDiagnostic(err); diagnostic != "" {
			fmt.Fprintln(os.Stderr, diagnostic)
		}
		if diagnostic := managedgarm.CredentialEnrollmentDiagnostic(err); diagnostic != "" {
			fmt.Fprintln(os.Stderr, diagnostic)
		}
		if diagnostic := managedgarm.DormantReaderDiagnostic(err); diagnostic != "" {
			fmt.Fprintln(os.Stderr, diagnostic)
		}
		fmt.Fprintln(os.Stderr, "managed boundary unavailable; no writer authorization issued")
		os.Exit(1)
	}
	// Both generation reports are consumed as a single JSON document.
	if os.Args[1] != "inspect-post-terminal-dormant-reader" && os.Args[1] != "inspect-post-terminal-dormant-boot" && os.Args[1] != "inspect-post-terminal-upstream-trust" && os.Args[1] != "inspect-post-terminal-managed-evidence" && os.Args[1] != "inspect-gateway-successor" && os.Args[1] != "replace-gateway-successor" && os.Args[1] != "abort-gateway-successor" && os.Args[1] != "inspect-gateway-successor-terminal" && os.Args[1] != "inspect-gateway-successor-recovery" && os.Args[1] != "recover-gateway-successor" && os.Args[1] != "inspect-enrolled-controller" && os.Args[1] != "inspect-initial-controller-url-generation" && os.Args[1] != "inspect-current-controller-url-generation" {
		fmt.Println("managed boundary step completed; writer activation remains disabled")
	}
}
