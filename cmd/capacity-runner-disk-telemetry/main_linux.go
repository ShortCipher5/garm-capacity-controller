// capacity-runner-disk-telemetry exposes only a reviewed, leased display read.
package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch {
	case len(os.Args) == 2 && os.Args[1] == "supervise-reviewed":
		err = remotedisktelemetry.SuperviseInstalled(ctx)
	case len(os.Args) == 2 && os.Args[1] == "read-original":
		err = remotedisktelemetry.ReadInstalledOriginal(ctx, os.Stdout)
	default:
		err = remotedisktelemetry.ServeLocalInherited(ctx, os.Args[1:])
	}
	if err != nil {
		if errors.Is(err, remotedisktelemetry.ErrLocalDaemonCustody) {
			fmt.Fprintln(os.Stderr, "independently reviewed daemon mount custody unavailable")
		} else {
			fmt.Fprintln(os.Stderr, "reviewed local runner disk telemetry unavailable")
		}
		os.Exit(1)
	}
}
