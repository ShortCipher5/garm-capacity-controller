// Command capacity-runner-cpu is an optional host-local controller for an
// exclusive runner service slice. No remote targets or arbitrary cgroup paths.
package main

import (
	"context"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/runnercpu"
	"log"
	"os"
	"os/signal"
	"syscall"
)

func main() {
	if len(os.Args) != 1 || os.Getenv("GARM_RUNNER_CPU_ENABLED") != "1" {
		log.Fatal("runtime control disabled")
	}
	if err := os.Setenv("GARM_HOST_METRICS_COUNTERS", "1"); err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := runnercpu.Run(ctx, hostinventory.ReadCPUSample); err != nil {
		log.Fatal(err)
	}
}
