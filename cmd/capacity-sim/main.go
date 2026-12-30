// capacity-sim is an offline demonstration. It never invokes external APIs.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func main() {
	lifecycle := flag.Bool("lifecycle-study", false, "compare reordered synthetic runner evidence across a disposable ledger restart")
	cpu := flag.Bool("cpu-study", false, "read a synthetic CPU allowance and load segments from stdin and model a placement across a disposable ledger restart")
	study := flag.Bool("queue-study", false, "read offline scheduling scenarios from stdin and compare queue ranks before and after reopening a disposable ledger")
	bursts := flag.Int("turnover-bursts", 0, "write an offline one-slot turnover CSV for 1 to 100 bursts of ten synthetic jobs")
	seed := flag.Uint64("turnover-seed", 1, "seed for duplicate arrival selection")
	receipts := flag.Int("retirement-limit", -1, "stop after this many modeled retirement receipts, leaving the next original charged")
	replay := flag.Bool("incident-replay", false, "replay synthetic provisioning polls from standard input in a disposable incident journal")
	example := flag.String("recovery-example", "", "create synthetic SQLite recovery records in a new directory")
	path := flag.String("ledger", "demo.ledger.json", "disposable local simulation ledger")
	key := flag.String("key", "", "stable simulation request identity (required)")
	pool := flag.String("pool", "example/app", "synthetic pool")
	host := flag.String("host", "host-a", "synthetic host")
	flag.Parse()
	if *lifecycle {
		if flag.NArg() != 0 || flag.NFlag() != 1 || lifecycleStudy(os.Stdout) != nil {
			fmt.Fprintln(os.Stderr, "Use --lifecycle-study alone. Synthetic lifecycle report incomplete.")
			os.Exit(1)
		}
		return
	}
	if *cpu {
		if flag.NArg() != 0 || flag.NFlag() != 1 {
			fmt.Fprintln(os.Stderr, "Use --cpu-study alone.")
			os.Exit(1)
		}
		if err := cpuReport(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Synthetic CPU study unavailable.", err)
			os.Exit(1)
		}
		return
	}
	if *study {
		if flag.NArg() != 0 || flag.NFlag() != 1 {
			fmt.Fprintln(os.Stderr, "Use --queue-study alone.")
			os.Exit(1)
		}
		if err := queueReport(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, "Synthetic queue report incomplete.", err)
			os.Exit(1)
		}
		return
	}
	if *replay {
		if flag.NArg() != 0 || flag.NFlag() != 1 || adminview.ReplaySyntheticIncidents(os.Stdin, os.Stdout) != nil {
			fmt.Fprintln(os.Stderr, "Synthetic incident replay incomplete. Supply only --incident-replay and a valid sequence of synthetic polls.")
			os.Exit(1)
		}
		return
	}
	turnover := 0
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "turnover-bursts" || f.Name == "turnover-seed" || f.Name == "retirement-limit" {
			turnover++
		}
	})
	if turnover > 0 {
		if flag.NArg() != 0 || flag.NFlag() != turnover {
			fmt.Fprintln(os.Stderr, "Use turnover options alone.")
			os.Exit(1)
		}
		if err := turnoverReport(os.Stdout, *bursts, *seed, *receipts); err != nil {
			fmt.Fprintln(os.Stderr, "Synthetic turnover report incomplete.", err)
			os.Exit(1)
		}
		return
	}
	if *example != "" {
		if err := recoveryExample(*example); err != nil {
			fmt.Fprintln(os.Stderr, "Synthetic recovery example unavailable:", err)
			os.Exit(1)
		}
		fmt.Println("Offline example created. Compare disabled.db with later.db. Keep both disabled.")
		return
	}
	budget := admission.Resources{CPU: 6000, RAM: 12288, Runners: 6}
	config := admission.Config{
		Global:            budget,
		MaxObservationAge: 5 * time.Minute,
		Hosts: map[string]admission.Host{
			"host-a": {Budget: admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}, Mode: "enabled", Healthy: true, ObservedAt: time.Now()},
			"host-b": {Budget: admission.Resources{CPU: 4000, RAM: 8192, Runners: 4}, Mode: "draining", Healthy: true, ObservedAt: time.Now()},
		},
		Pools: map[string]admission.Pool{
			"example/app": {Budget: budget, Hosts: []string{"host-a", "host-b"}},
			"example/api": {Budget: budget, Hosts: []string{"host-a", "host-b"}},
		},
	}
	store, err := admission.Open(*path, config)
	if err != nil {
		fmt.Fprintln(os.Stderr, "simulation ledger unavailable")
		os.Exit(1)
	}
	decision, err := store.Admit(admission.Request{Key: *key, Pool: *pool, Host: *host, Resources: admission.Resources{CPU: 1000, RAM: 2048, Runners: 1}})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := json.NewEncoder(os.Stdout).Encode(decision); err != nil {
		os.Exit(1)
	}
}
