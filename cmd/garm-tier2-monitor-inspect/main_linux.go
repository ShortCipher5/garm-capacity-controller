//go:build linux

// garm-tier2-monitor-inspect is the zero-argument static read-only monitor inventory binary.
package main

import (
	"context"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func main() {
	if len(os.Args) != 1 || os.Geteuid() != 0 {
		os.Exit(2)
	}
	scope, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	timer := time.AfterFunc(8*time.Second, func() { os.Exit(2) })
	defer timer.Stop()
	if incussetup.RunTier2InstalledMonitorProbe(scope, os.Stdin, os.Stdout) != nil {
		os.Exit(2)
	}
}
