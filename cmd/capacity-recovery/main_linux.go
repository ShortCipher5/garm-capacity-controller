// Command capacity-recovery rehearses disabled restoration on an isolated host.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/recoveryset"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	src := flag.String("point", "", "private recovery point directory")
	digest := flag.String("digest", "", "independent manifest SHA-256")
	later := flag.String("later", "", "later recovery point")
	pin := flag.String("later-digest", "", "independent later SHA-256")
	dst := flag.String("destination", "", "new private disabled file in a separate directory")
	isolated := flag.Bool("isolated", false, "confirm independent custody, isolated reviewer and fenced replay")
	flag.Parse()
	if flag.NArg() != 0 || !*isolated || *dst == "" || *src == "" || *digest == "" {
		flag.Usage()
		os.Exit(2)
	}
	parent, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	r, e := recoveryset.Rehearse(ctx, *src, *digest, *later, *pin, *dst)
	if e != nil || json.NewEncoder(os.Stdout).Encode(r) != nil {
		fmt.Fprintln(os.Stderr, "Recovery incomplete. Preserve all artifacts and inspect destination before any retry.")
		os.Exit(1)
	}
}
