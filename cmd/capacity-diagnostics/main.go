// Command capacity-diagnostics reads a local canonical diagnostic bundle.
package main

import (
	"encoding/json"
	"fmt"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diagnostic"
	"io"
	"os"
)

func main() {
	b, e := io.ReadAll(io.LimitReader(os.Stdin, diagnostic.Limit+1))
	v, err := diagnostic.Verify(b)
	if e != nil || err != nil {
		fmt.Fprintln(os.Stderr, "Invalid or unsupported diagnostic bundle")
		os.Exit(1)
	}
	out := json.NewEncoder(os.Stdout)
	out.SetIndent("", "  ")
	if out.Encode(v) != nil {
		os.Exit(1)
	}
}
