//go:build linux && go1.26

// A one-shot, read-only worker. No CLI usage or error payload is exposed.
package main

import (
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incussetup"
)

func main() {
	if incussetup.RunBridgeDPKGDiagnosticWorker(os.Args[1:]) != nil {
		os.Exit(2)
	}
}
