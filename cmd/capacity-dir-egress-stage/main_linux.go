//go:build linux

package main

import (
	"fmt"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircapsule"
)

func main() {
	if err := dircapsule.RunStage(); err != nil {
		fmt.Fprintln(os.Stderr, "dir capsule stage:", err)
		os.Exit(1)
	}
}
