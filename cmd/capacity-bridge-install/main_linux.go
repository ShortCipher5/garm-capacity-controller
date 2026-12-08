//go:build linux && go1.26

// capacity-bridge-install is the restricted, one-attempt native prerequisite
// worker spawned exclusively by capacity-bridge-target-owner inside isolated
// Linux namespaces under held dpkg locks. It never invokes apt, dpkg, or a shell.
package main

import (
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func main() {
	if err := incussetup.RunBridgeInstallWorker(os.Args); err != nil {
		os.Exit(1)
	}
}
