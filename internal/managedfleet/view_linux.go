// Package managedfleet reads a single request's protected stock read scope.
// It cannot modify the startup settings manager or the stock transport.
package managedfleet

import (
	"crypto/sha256"
	"maps"
	"path/filepath"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedprojection"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type View struct {
	pins   map[string]managedprojection.PoolPin
	path   string
	digest [32]byte
}

// Open bypasses additions for an exact startup pool. Its recovery and
// metadata remain available even during an invalid staged change.
func Open(path, pool string, startup map[string]bool) (View, error) {
	if startup[pool] || path == "" {
		return View{}, nil
	}
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return View{}, securefiles.ErrFile
	}
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return View{}, err
	}
	pins, err := managedprojection.ParseAdditions(raw, startup)
	if err != nil {
		return View{}, err
	}
	return View{pins, path, sha256.Sum256(raw)}, nil
}

func (v View) Current() bool {
	if v.path == "" {
		return true
	}
	raw, err := securefiles.Read(v.path, 1<<20)
	return err == nil && sha256.Sum256(raw) == v.digest
}

func (v View) Allows(pool string, startup map[string]bool) bool {
	_, ok := v.pins[pool]
	return startup[pool] || ok
}

// Metadata is an exact lookup. ReadScopedMetadata checks stock's own pool
// facts before and after reading the pending instance's JIT material.
func (v View) Metadata(pool string, providers, repositories map[string]bool) (map[string]bool, map[string]bool) {
	if p, ok := v.pins[pool]; ok {
		return map[string]bool{p.Provider: true}, map[string]bool{p.Repository: true}
	}
	return providers, repositories
}

func (v View) Demand(raw []byte, path string, providers, repositories map[string]bool) ([]byte, error) {
	return managedprojection.FleetDemand(raw, path, providers, repositories, v.pins)
}

// Inventory must include unknown pools belonging to an approved provider.
// Filtering them out could turn an ambiguous resource into apparent absence.
func (v View) Instances(raw []byte, providers map[string]bool) ([]byte, error) {
	if len(v.pins) > 0 {
		providers = maps.Clone(providers)
		for _, p := range v.pins {
			providers[p.Provider] = true
		}
	}
	return managedprojection.Instances(raw, providers)
}
