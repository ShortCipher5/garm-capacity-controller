// capacity-notification-preview reads detached evidence. No destination,
// service identity, active incident journal or transport is loaded.
package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/notify"
)

func main() {
	const limit = 4 << 20
	raw, err := io.ReadAll(io.LimitReader(os.Stdin, limit+1))
	var input notify.Review
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err == nil && len(raw) <= limit && dec.Decode(&input) == nil && dec.Decode(new(any)) == io.EOF {
		if v, e := input.Preview(); e == nil && json.NewEncoder(os.Stdout).Encode(v) == nil {
			return
		}
	}
	fmt.Fprintln(os.Stderr, "routing preview unavailable")
	os.Exit(1)
}
