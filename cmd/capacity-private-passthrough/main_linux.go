//go:build linux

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

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func run(ctx context.Context, args []string) error {
	if os.Geteuid() != 0 || len(args) != 2 || (args[0] != "--allow-disposable-private-passthrough" && args[0] != "observe-generation") || managedgarm.ValidateSupervisorFilePath(args[1]) != nil {
		return managedgarm.ErrBoundary
	}
	raw, e := securefiles.Read(args[1], 64<<10)
	if e != nil {
		return managedgarm.ErrBoundary
	}
	var c managedgarm.PrivatePassthroughConfig
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return managedgarm.ErrBoundary
	}
	if args[0] == "observe-generation" {
		if c.ExpectedGeneration != "" {
			return managedgarm.ErrBoundary
		}
		pin, e := managedgarm.ObservePrivatePassthroughGeneration(ctx, c)
		if e != nil {
			return e
		}
		fmt.Println(pin)
		return nil
	}
	return managedgarm.ServePrivatePassthrough(ctx, c)
}
func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if run(ctx, os.Args[1:]) != nil {
		fmt.Fprintln(os.Stderr, "private passthrough unavailable; preserve state and re-review the exact generation")
		os.Exit(1)
	}
}
