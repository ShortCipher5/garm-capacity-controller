// Command capacity-placement-study evaluates bounded synthetic fixtures only.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
)

func run(in io.Reader, out io.Writer) error {
	const limit = 256 << 10
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit || !json.Valid(raw) {
		return errors.New("expected one fixture of at most 256 KiB")
	}
	// Go's fixed-array decoder discards excess elements and pads missing
	// dimensions. Reject both before passing a size to the planner.
	var shape struct {
		Global, Pool []int64
		Hosts        []struct{ Budget []int64 }
		Held, Jobs   []struct{ Size []int64 }
		Probe        struct{ Size []int64 }
	}
	if json.Unmarshal(raw, &shape) != nil || len(shape.Global) != 4 || len(shape.Pool) != 4 || len(shape.Probe.Size) != 4 {
		return capacitybroker.ErrSnapshot
	}
	for _, h := range shape.Hosts {
		if len(h.Budget) != 4 {
			return capacitybroker.ErrSnapshot
		}
	}
	for _, j := range append(shape.Held, shape.Jobs...) {
		if len(j.Size) != 4 {
			return capacitybroker.ErrSnapshot
		}
	}
	var fixture capacitybroker.PlacementStudy
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if err := d.Decode(&fixture); err != nil {
		return capacitybroker.ErrSnapshot
	}
	report, err := capacitybroker.ComparePlacements(fixture)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func main() {
	if err := run(os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
