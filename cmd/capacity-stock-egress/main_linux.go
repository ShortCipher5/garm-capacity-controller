//go:build linux

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func run(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 || len(args) != 2 || (args[0] != "--allow-disposable-stock-egress" && args[0] != "observe-generation" && args[0] != "observe-listener" && args[0] != "preflight-network" && args[0] != "observe-boot-firewall" && args[0] != "--allow-disposable-stock-firewall-commissioning" && args[0] != "observe-policy-transition" && args[0] != "--allow-disposable-stock-policy-transition") || managedgarm.ValidateSupervisorFilePath(args[1]) != nil {
		return managedgarm.ErrBoundary
	}
	raw, e := securefiles.Read(args[1], 64<<10)
	if e != nil {
		return managedgarm.ErrBoundary
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if args[0] == "observe-listener" {
		var b managedgarm.StockEgressBinding
		if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF || b.ExpectedListener != "" {
			return managedgarm.ErrBoundary
		}
		pin, e := managedgarm.ObserveStockEgressListener(ctx, b)
		if e != nil {
			return e
		}
		fmt.Println(pin)
		return nil
	}
	if args[0] == "observe-boot-firewall" || args[0] == "--allow-disposable-stock-firewall-commissioning" {
		var b managedgarm.StockEgressFirewallCommissioning
		if d.Decode(&b) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		if args[0] == "observe-boot-firewall" {
			pin, e := managedgarm.ObserveStockEgressBootRuleset(ctx, b)
			if e != nil {
				return e
			}
			fmt.Println(pin)
			return nil
		}
		return managedgarm.CommissionStockEgressFirewall(ctx, b)
	}
	if args[0] == "observe-policy-transition" || args[0] == "--allow-disposable-stock-policy-transition" {
		var t managedgarm.StockEgressPolicyTransition
		if d.Decode(&t) != nil || d.Decode(new(any)) != io.EOF {
			return managedgarm.ErrBoundary
		}
		if args[0] == "observe-policy-transition" {
			pin, e := managedgarm.ObserveStockEgressPolicyTransition(ctx, t)
			if e != nil {
				return e
			}
			fmt.Println(pin)
			return nil
		}
		return managedgarm.ApplyStockEgressPolicyTransition(ctx, t)
	}
	var c managedgarm.StockEgressConfig
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return managedgarm.ErrBoundary
	}
	if args[0] == "preflight-network" {
		return managedgarm.StockEgressPreflightNetwork(ctx, c)
	}
	if args[0] == "observe-generation" {
		if c.ExpectedGeneration != "" {
			return managedgarm.ErrBoundary
		}
		pin, e := managedgarm.ObserveStockEgressGeneration(ctx, c)
		if e != nil {
			return e
		}
		fmt.Println(pin)
		return nil
	}
	return managedgarm.ServeStockEgress(ctx, c, args[1])
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "disposable stock egress unavailable; preserve state and independently re-review the generation")
		os.Exit(1)
	}
}
