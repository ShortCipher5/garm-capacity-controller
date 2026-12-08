//go:build linux

// capacity-bridge-target-owner is never started by the ordinary gateway.
// The explicit opt-in uses only the root-owned commissioned target profile.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func main() {
	if len(os.Args) != 2 || os.Args[1] != "--enable-commissioned-target-owner" {
		fmt.Fprintln(os.Stderr, "bridge target owner disabled")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := incussetup.RunBridgeTargetOwner(ctx, "/etc/garm/bridge-target-owner.json"); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintln(os.Stderr, "bridge target owner withheld")
		os.Exit(1)
	}
}
