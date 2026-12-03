package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/gateway"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	common "github.com/cloudbase/garm-provider-common/params"
)

func TestStaticConfigCheckIsLocalAndDoesNotCreateDatabase(t *testing.T) {
	keys := credentials(t)
	dir := t.TempDir()
	token := filepath.Join(dir, "garm.token")
	if e := os.WriteFile(token, []byte("fixture-token"), 0600); e != nil {
		t.Fatal(e)
	}
	db := filepath.Join(dir, "must-not-exist.db")
	c := configuration{Listen: "127.0.0.1:8443", Controller: "controller-test", Database: db, IdentityFile: filepath.Join(dir, "must-not-exist.identity"), Pools: map[string]gateway.PoolPolicy{"pool-a": {Host: "host-a", CPU: 1000, RAM: 1024, Flavor: "small", Image: "linux", Fingerprint: strings.Repeat("a", 64), Profiles: []string{"base"}, Type: "container", Arch: common.Amd64}}, Hosts: map[string]hostConfiguration{"host-a": {Endpoint: "https://incus.invalid", Project: "runners", TLS: keys.otherFiles}}, Garm: garmConfiguration{Endpoint: "https://garm.invalid", TokenFile: token, TLS: keys.otherFiles, Providers: []string{"capacity"}}, ServerTLS: keys.serverFiles, ProviderFingerprints: []string{strings.Repeat("b", 64)}}
	if e := checkStaticConfig(c, false); e != nil {
		t.Fatal("valid scoped static config refused", e)
	}
	t.Run("native stock scope parity", func(t *testing.T) {
		c := c
		c.Pools = map[string]gateway.PoolPolicy{"pool-a": c.Pools["pool-a"], "pool-b": c.Pools["pool-a"]}
		c.EnableStockProvider = true
		first := gatewayrpc.StockScope{Controller: c.Controller, PoolID: "pool-a", ProviderName: "capacity", ClientFingerprint: strings.Repeat("c", 64)}
		second := gatewayrpc.StockScope{Controller: c.Controller, PoolID: "pool-b", ProviderName: "capacity", ClientFingerprint: strings.Repeat("d", 64)}
		duplicate := second
		duplicate.PoolID = first.PoolID
		c.StockProviderScopes = []gatewayrpc.StockScope{first, duplicate}
		if err := checkStaticConfig(c, false); err != nil {
			t.Fatal("non-native stock may retain two distinct leaves for one scope", err)
		}

		// Check only shape: no native store, owner certificates or connections
		// should be required by this static validation.
		c.NativeStock = map[string]nativeStockPoolConfiguration{"pool-a": {}, "pool-b": {}}
		if err := checkStaticConfig(c, false); err == nil {
			t.Fatal("static check accepted duplicate native pool scope")
		}
		c.StockProviderScopes = []gatewayrpc.StockScope{first}
		if err := checkStaticConfig(c, false); err == nil {
			t.Fatal("static check accepted incomplete native pool scope coverage")
		}
		c.StockProviderScopes = []gatewayrpc.StockScope{first, second}
		c.NativeStock = map[string]nativeStockPoolConfiguration{"pool-a": {}, "wrong-pool": {}}
		if err := checkStaticConfig(c, false); err == nil {
			t.Fatal("static check accepted an unscoped native pool at equal count")
		}
		c.NativeStock = map[string]nativeStockPoolConfiguration{"pool-a": {}, "pool-b": {}}
		c.EnableStockProvider = false
		if err := checkStaticConfig(c, false); err == nil {
			t.Fatal("static check accepted native pools without stock provider enabled")
		}
		c.EnableStockProvider = true
		if err := checkStaticConfig(c, false); err != nil {
			t.Fatal("exact native stock pool scope coverage should pass static shape check", err)
		}
	})
	if _, e := os.Stat(db); !os.IsNotExist(e) {
		t.Fatal("preflight touched database", e)
	}
	if _, e := os.Stat(c.IdentityFile); !os.IsNotExist(e) {
		t.Fatal("preflight touched identity", e)
	}
	read := filepath.Join(dir, "admin.read")
	if e := os.WriteFile(read, []byte(strings.Repeat("1", 64)), 0600); e != nil {
		t.Fatal(e)
	}
	c.Admin = &adminConfiguration{Listen: "127.0.0.1:9443", TLS: keys.serverFiles, TokenFile: read}
	if e := checkStaticConfig(c, false); e != nil {
		t.Fatal("valid admin preflight", e)
	}
	c.Admin.EnableIncusSetup = true
	if checkStaticConfig(c, false) == nil {
		t.Fatal("enabled SSH install with no private target configuration passed preflight")
	}
	if _, e := os.Stat(db); !os.IsNotExist(e) {
		t.Fatal("preflight touched database", e)
	}
	c.Admin = nil
	c.Listen = "0.0.0.0:8443"
	if checkStaticConfig(c, false) == nil {
		t.Fatal("non-loopback accepted")
	}
	c.Listen = "127.0.0.1:8443"
	c.Listen = "127.0.0.1:notaport"
	if checkStaticConfig(c, false) == nil {
		t.Fatal("invalid port accepted")
	}
	c.Listen = "127.0.0.1:8443"
	p := c.Pools["pool-a"]
	p.Arch = "unsupported"
	c.Pools["pool-a"] = p
	if checkStaticConfig(c, false) == nil {
		t.Fatal("unsupported arch accepted")
	}
	p.Arch = common.Amd64
	c.Pools["pool-a"] = p
	c.PreparationPools = map[string]gateway.PreparationPoolPolicy{"wrong-pool": {}}
	if checkStaticConfig(c, false) == nil {
		t.Fatal("invalid preparation routing accepted")
	}
	c.PreparationPools = nil
	c.SourceFingerprints = []string{strings.Repeat("b", 64)}
	if checkStaticConfig(c, false) == nil {
		t.Fatal("overlapping provider/source role accepted")
	}
}
