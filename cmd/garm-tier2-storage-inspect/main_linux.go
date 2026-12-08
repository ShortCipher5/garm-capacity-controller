//go:build linux

// garm-tier2-storage-inspect is the only fixed argv commissioned storage probe.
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
	scope, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	// If a broken writer withholds EOF despite the fixed SSH caller, a
	// process-level deadline remains effective even while reading stdin.
	timer := time.AfterFunc(9*time.Second, func() { os.Exit(2) })
	defer timer.Stop()
	if incussetup.RunTier2InstalledStorageProbe(scope, os.Stdin, os.Stdout) != nil {
		os.Exit(2)
	}
}
