// Package diskallocation defines the fixed, read-only installed observer projection.
// It is not a provisioning API or a durable receipt: validity is scoped to
// one fresh, authenticated response from the configured gateway.
package diskallocation

import (
	"encoding/hex"
	"time"
)

const Path = "/v1/observe-disk-allocation"

type Receipt struct {
	Controller    string    `json:"controller"`
	Pool          string    `json:"pool"`
	Host          string    `json:"host"`
	Reservation   string    `json:"reservation"`
	Operation     string    `json:"create_operation"`
	StockInstance string    `json:"stock_instance"`
	Project       string    `json:"project"`
	Instance      string    `json:"instance"`
	UUID          string    `json:"incus_uuid"`
	Generation    string    `json:"incus_generation"`
	Created       time.Time `json:"created_at"`
	Server        string    `json:"server"`
	Version       string    `json:"version"`
	ServerSPKI    string    `json:"server_spki"`
}

func Hash(s string) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 32 && hex.EncodeToString(b) == s && s != "0000000000000000000000000000000000000000000000000000000000000000"
}
