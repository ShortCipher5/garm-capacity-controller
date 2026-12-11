package main

import (
	"fmt"
	"path/filepath"
)

// Each installation is one pool, private native daemon and original fence.
// Two installations on the same physical machine share its inventory and locks.
func (r *renderer) layoutNames() []string {
	names := []string{r.hostA, r.hostB}
	if r.fourRoutes {
		names = append(names, r.hostB+"-repo-a", r.hostA+"-repo-b")
	}
	return names
}

func (r *renderer) physicalAndRepo(index int) (string, string) {
	switch index {
	case 0:
		return r.hostA, r.hostA
	case 1:
		return r.hostB, r.hostB
	case 2:
		return r.hostB, r.hostA
	default:
		return r.hostA, r.hostB
	}
}

func (h *hostFixture) localURL(port int) string {
	return fmt.Sprintf("https://127.0.0.%d:%d", h.index+1, port)
}

func (r *renderer) renderRouteInventory() {
	if !r.fourRoutes {
		return
	}
	var entries []map[string]string
	for _, key := range r.order {
		h := r.hosts[key]
		dir := filepath.Join(r.out, "hosts", key)
		entries = append(entries, map[string]string{"physical_host": h.allocation.Host, "repository_id": h.repoUUID, "pool_id": h.poolUUID, "lane_config": filepath.Join(dir, "lane-provisioner.json"), "prepare_config": filepath.Join(dir, "prepare-dir-birth.json"), "birth_config": filepath.Join(dir, "platform", "birth.json"), "service_roles": filepath.Join(dir, "roles")})
	}
	writeGenerationDoc(filepath.Join(r.out, "four-pool-routes.json"), entries)
}

// Preserve each enrolled device mount's parent while giving every original
// its own journal and immutable head. Physical loop locks remain host-wide.
func (r *renderer) scopeStatePaths(h *hostFixture, doc map[string]any, keys ...string) {
	if !r.fourRoutes {
		return
	}
	for _, key := range keys {
		p, ok := doc[key].(string)
		if !ok || p == "" {
			fatal(fmt.Errorf("missing %s for %s", key, h.poolUUID))
		}
		doc[key] = filepath.Join(filepath.Dir(p), h.poolUUID, filepath.Base(p))
	}
}
