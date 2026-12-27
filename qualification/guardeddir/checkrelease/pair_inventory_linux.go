package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
)

// Offline structural check only. The independent observer attests transport,
// freshness, challenge custody and the writer's actual post-barrier join.
func checkInventory(r io.Reader, w io.Writer) error {
	const limit = 2 << 20
	raw, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil || len(raw) > limit {
		return errTurnover
	}
	var envelope struct {
		Challenge   string                   `json:"challenge"`
		Observation dirinventory.Observation `json:"observation"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&envelope) != nil || dec.Decode(new(any)) != io.EOF || !envelope.Observation.Complete() {
		return errTurnover
	}
	token, err := hex.DecodeString(envelope.Challenge)
	if err != nil || len(token) != 32 || envelope.Challenge == strings.Repeat("0", 64) || hex.EncodeToString(token) != envelope.Challenge {
		return errTurnover
	}
	o := envelope.Observation
	result := map[string]string{"host": o.Host, "identity": o.HostIdentitySHA256, "boot": o.BootID, "challenge": envelope.Challenge}
	for _, g := range o.Generations {
		if g.State == "retired" {
			continue
		}
		if g.State != "allocated" || len(g.Instances) != 1 || !g.Instances[0].Running || len(g.Operations) != 0 || result["allocation"] != "" {
			return errTurnover
		}
		a := g.Allocation
		result["allocation"] = a.Digest()
		result["pool"] = a.GARMPoolID
		result["group"] = a.GroupID
		result["controller"] = a.Controller
	}
	return json.NewEncoder(w).Encode(result)
}
