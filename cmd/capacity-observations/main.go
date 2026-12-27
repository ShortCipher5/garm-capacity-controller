// Command capacity-observations imports bounded JSON Lines from a trusted
// producer. It has no network client and never opens an admission ledger.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observations"
)

func main() {
	dir := flag.String("directory", "", "absolute private archive directory")
	lineage := flag.String("lineage", "", "fleet lineage ID")
	initDB := flag.Bool("init", false, "create a new archive and exit")
	days := flag.Int("retention-days", 90, "event retention, used only with -init")
	max := flag.Int("max-events", 100000, "event count ceiling, used only with -init")
	prune := flag.Bool("prune", false, "expire old evidence without ingesting events")
	backup := flag.String("backup-to", "", "snapshot to a new private archive directory")
	verify := flag.Bool("verify", false, "check archive compatibility and integrity without importing")
	flag.Parse()
	modes := 0
	for _, enabled := range []bool{*initDB, *prune, *verify, *backup != ""} {
		if enabled {
			modes++
		}
	}
	if flag.NArg() != 0 || modes > 1 {
		flag.Usage()
		os.Exit(2)
	}
	if *verify || *backup != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		var err error
		if *verify {
			err = observations.Verify(ctx, *dir, *lineage)
		} else {
			err = observations.Backup(ctx, *dir, *lineage, *backup)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "unable to verify observation archive or snapshot")
			os.Exit(1)
		}
		fmt.Println("compatible observation archive verified")
		return
	}
	if *initDB {
		if observations.Init(*dir, *lineage, *days, *max) != nil {
			fmt.Fprintln(os.Stderr, "unable to initialize private observation archive")
			os.Exit(1)
		}
		return
	}
	n, err := ingest(*dir, *lineage, *prune, os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, "observation batch rejected, check identity, schema, timestamps and retention")
		os.Exit(1)
	}
	fmt.Printf("inserted %d observations\n", n)
}

func ingest(dir, lineage string, prune bool, input io.Reader) (int, error) {
	events := []observations.Event{}
	if !prune {
		scanner := bufio.NewScanner(input)
		scanner.Buffer(nil, observations.MaxEventBytes+2)
		for scanner.Scan() {
			var event observations.Event
			line := scanner.Bytes()
			var provenance struct {
				Synthetic *bool `json:"synthetic"`
			}
			if len(events) >= observations.MaxBatch || len(line) > observations.MaxEventBytes || !utf8.Valid(line) || gatewayrpc.Decode(bytes.NewReader(line), &event) != nil || json.Unmarshal(line, &provenance) != nil || provenance.Synthetic == nil {
				return 0, observations.ErrInvalid
			}
			events = append(events, event)
		}
		if scanner.Err() != nil || len(events) == 0 {
			return 0, errors.New("missing or oversized input")
		}
	}
	a, err := observations.Open(dir, lineage, true)
	if err != nil {
		return 0, err
	}
	defer a.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	return a.Import(ctx, events)
}
