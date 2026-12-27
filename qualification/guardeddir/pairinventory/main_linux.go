// Private observer helper. Invoke only after the independent writer barrier.
// No control, registration, signing, enrollment or reconciliation authority.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const mail = "/var/lib/garm-pair/observer"

func collect() error {
	raw, err := securefiles.Read("/etc/garm-qualification/observer/inventory.json", 65536)
	if err != nil {
		return err
	}
	var cfg map[string]dirinventory.ClientConfig
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&cfg) != nil || dec.Decode(new(any)) != io.EOF || len(cfg) != 2 || cfg["a"].Host == "" || cfg["b"].Host == "" || cfg["a"].Host == cfg["b"].Host || cfg["a"].HostIdentitySHA256 == cfg["b"].HostIdentitySHA256 {
		return dirinventory.ErrIncomplete
	}
	var req struct {
		Nonce string
		Op    string
	}
	raw, err = os.ReadFile(filepath.Join(mail, "request.json"))
	if err != nil || json.Unmarshal(raw, &req) != nil || len(req.Nonce) != 64 {
		return dirinventory.ErrIncomplete
	}
	if _, err = hex.DecodeString(req.Nonce); err != nil {
		return err
	}
	switch req.Op {
	case "inspect", "arm_a", "arm_b", "contention", "terminal", "close":
	default:
		return dirinventory.ErrIncomplete
	}
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	hosts := map[string]any{}
	for _, slot := range []string{"a", "b"} {
		client, err := cfg[slot].Open()
		if err != nil {
			return err
		}
		obs, wire, err := client.InventoryEvidence(ctx)
		client.Close()
		if err != nil {
			return err
		}
		path := filepath.Join(mail, req.Nonce+"-"+slot+".json")
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			return err
		}
		_, err = f.Write(wire)
		if err == nil {
			err = f.Sync()
		}
		if e := f.Close(); err != nil || e != nil {
			return dirinventory.ErrIncomplete
		}
		hosts[slot] = map[string]any{"host": obs.Host, "identity": obs.HostIdentitySHA256, "boot": obs.BootID, "at": obs.ObservedAt.Truncate(time.Microsecond), "inventory_sha256": fmt.Sprintf("%x", sha256.Sum256(wire))}
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"nonce": req.Nonce, "hosts": hosts})
}

func main() {
	if len(os.Args) != 1 || collect() != nil {
		fmt.Fprintln(os.Stderr, "physical_inventory_not_reconciled")
		os.Exit(1)
	}
}
