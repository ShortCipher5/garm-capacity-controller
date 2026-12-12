//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

// fleetEnrollmentBundle is one deployment-provisioned host/pool onboarding
// record. It carries only file references to protected credentials, never
// secret bytes, and confers no placement authority until the operator enrolls
// the matching scope in the active ledger.
type fleetEnrollmentBundle struct {
	ID            string                     `json:"id"`
	Inventory     *dirinventory.ClientConfig `json:"inventory,omitempty"`
	LaneTemplate  *writerGuardedDirConfig    `json:"lane_template,omitempty"`
	ProfileRecipe json.RawMessage            `json:"profile_recipe,omitempty"`

	parsedRecipe *adminview.BrokerProfileRecipe
}

func loadFleetEnrollmentBundles(dash *writerFleetDashboardConfig) []fleetEnrollmentBundle {
	if dash == nil || dash.EnrollmentDir == "" || !filepath.IsAbs(dash.EnrollmentDir) {
		return nil
	}
	info, err := os.Lstat(dash.EnrollmentDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0022 != 0 {
		return nil
	}
	entries, err := os.ReadDir(dash.EnrollmentDir)
	if err != nil || len(entries) > 128 {
		return nil
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
	var out []fleetEnrollmentBundle
	seen := map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasSuffix(name, ".json") || len(out) >= 128 {
			continue
		}
		raw, err := securefiles.Read(filepath.Join(dash.EnrollmentDir, name), 1<<20)
		if err != nil {
			continue
		}
		var b fleetEnrollmentBundle
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&b) != nil || dec.Decode(new(any)) != io.EOF || b.ID == "" || len(b.ID) > 128 {
			continue
		}
		if seen[b.ID] {
			return nil
		}
		seen[b.ID] = true
		if len(b.ProfileRecipe) > 0 {
			recipes, err := adminview.ParseBrokerProfileRecipes(append([]byte("["), append(b.ProfileRecipe, ']')...))
			if err != nil || len(recipes) != 1 {
				continue
			}
			b.parsedRecipe = &recipes[0]
		}
		if b.Inventory == nil && b.LaneTemplate == nil && b.parsedRecipe == nil {
			continue
		}
		out = append(out, b)
	}
	return out
}

type fleetEnrollmentManager struct {
	mu         sync.Mutex
	srv        *tier1writer.Server
	cfg        writerServeConfig
	reconciler *tier1writer.GuardedDirInventoryReconciler
	jobs       *demandobserver.FleetJobSources
	handler    *adminview.Handler
	hosts      map[string]func()
	templates  map[string]bool
	closes     []func()
}

func newFleetEnrollmentManager(srv *tier1writer.Server, cfg writerServeConfig, reconciler *tier1writer.GuardedDirInventoryReconciler, jobs *demandobserver.FleetJobSources, handler *adminview.Handler) *fleetEnrollmentManager {
	return &fleetEnrollmentManager{
		srv: srv, cfg: cfg, reconciler: reconciler, jobs: jobs, handler: handler,
		hosts: map[string]func(){}, templates: map[string]bool{},
	}
}

// currentRecipe rejects a removed or ambiguous recipe even if a previous
// directory load retained its reader for an existing allocation.
func (m *fleetEnrollmentManager) currentRecipe(id string) (adminview.BrokerProfileRecipe, bool) {
	var found adminview.BrokerProfileRecipe
	dash := m.cfg.FleetDashboard
	if dash.BrokerProfileRecipesFile != "" {
		recipes, err := adminview.LoadBrokerProfileRecipes(dash.BrokerProfileRecipesFile)
		if err != nil {
			return found, false
		}
		for _, r := range recipes {
			if r.ID == id {
				found = r
			}
		}
	}
	bundles := loadFleetEnrollmentBundles(dash)
	for _, bundle := range bundles {
		if r := bundle.parsedRecipe; r != nil && r.ID == id {
			if found.ID != "" {
				return adminview.BrokerProfileRecipe{}, false
			}
			found = *r
		}
	}
	if found.FirstBirth != nil {
		scope := found.FirstBirth.Host.Scope
		for _, b := range bundles {
			cfg := b.LaneTemplate
			if cfg == nil || cfg.Route.Allocation.GARMPoolID != scope.PoolID {
				continue
			}
			if cfg.InitialCommissioning == nil || cfg.InitialCommissioning.Scope != scope || cfg.InitialCommissioning.ServerSPKI != found.FirstBirth.Host.ServerSPKI {
				return adminview.BrokerProfileRecipe{}, false
			}
			approvals, err := loadFleetJobApprovals(dash)
			if err != nil {
				return adminview.BrokerProfileRecipe{}, false
			}
			if _, _, err := m.laneAuthority(*cfg, approvals, false); err != nil {
				return adminview.BrokerProfileRecipe{}, false
			}
		}
	}
	return found, found.ID != ""
}

// Load registers only newly staged enrollment bundles whose exact scope or
// prospective birth receipt is already durable in the active ledger. Existing
// host readers, lane templates and running allocations are never replaced.
func (m *fleetEnrollmentManager) Load(ctx context.Context) error {
	if m == nil || m.cfg.FleetDashboard == nil || m.cfg.FleetDashboard.EnrollmentDir == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	bundles := loadFleetEnrollmentBundles(m.cfg.FleetDashboard)
	if len(bundles) == 0 {
		if info, err := os.Lstat(m.cfg.FleetDashboard.EnrollmentDir); err != nil || !info.IsDir() {
			return errConfig
		}
	}
	approvals, err := loadFleetJobApprovals(m.cfg.FleetDashboard)
	if err != nil {
		return err
	}
	pools := map[string]bool{}
	var recipes []adminview.BrokerProfileRecipe
	for _, static := range m.cfg.GuardedDir {
		if static.LaneTemplateOnly {
			pools[static.Route.Allocation.GARMPoolID] = true
		}
	}
	for _, b := range bundles {
		if b.LaneTemplate != nil {
			pool := b.LaneTemplate.Route.Allocation.GARMPoolID
			if pool == "" || pools[pool] {
				return errConfig
			}
			pools[pool] = true
		}
		if b.parsedRecipe != nil {
			recipes = append(recipes, *b.parsedRecipe)
		}
	}
	if len(recipes) > 0 && m.handler != nil {
		if err := m.handler.AddFleetProfileRecipes(recipes); err != nil {
			return err
		}
	}
	var trust *tls.Config
	for _, b := range bundles {
		if b.Inventory != nil {
			host := b.Inventory.Host
			if _, ok := m.hosts[host]; !ok {
				client, err := b.Inventory.Open()
				if err != nil {
					return err
				}
				if m.reconciler == nil {
					client.Close()
					return errConfig
				}
				if err := m.reconciler.RegisterHost(host, client.Inventory); err != nil {
					client.Close()
					if !errors.Is(err, tier1writer.ErrConflict) {
						return err
					}
				} else {
					m.hosts[host] = client.Close
					m.closes = append(m.closes, client.Close)
				}
			}
		}
		if b.LaneTemplate != nil {
			cfg := *b.LaneTemplate
			if !cfg.LaneTemplateOnly {
				return errConfig
			}
			a := cfg.Route.Allocation
			key := a.Host + "\x00" + a.GARMPoolID
			if m.templates[key] {
				continue
			}
			// A staged bundle may be loaded before the operator enrolls its
			// scope. Its inventory and recipe are available for review now; its
			// lane template activates only once the ledger holds the exact scope.
			act, _, err := m.srv.Store().LookupTier1Activation(ctx)
			if err != nil {
				return err
			}
			if !act.Spec.GuardsDirPool(a.GARMPoolID) {
				continue
			}
			peer := act.Spec.LaneProvisionerPeer(a.Host, a.GARMPoolID)
			if peer == "" {
				return errConfig
			}
			if birth, ok := act.Spec.CommissionedBirthScope(a.GARMPoolID); ok {
				if cfg.InitialCommissioning == nil || cfg.InitialCommissioning.Scope != birth.Scope || cfg.InitialCommissioning.ServerSPKI != birth.CommissionerSPKI {
					return errConfig
				}
			} else {
				matched := false
				for _, sc := range act.Spec.Scopes {
					if sc.Host == a.Host && sc.RepositoryID == a.RepositoryID && sc.GroupID == a.GroupID && sc.PoolID == a.GARMPoolID && act.Spec.GuardsDirPool(sc.PoolID) {
						matched = true
					}
				}
				if !matched {
					return errConfig
				}
			}
			policy, jobs, err := m.laneAuthority(cfg, approvals, true)
			if err != nil {
				return err
			}
			if trust == nil {
				trust, err = securefiles.LoadTLS(m.cfg.Garm.TLS)
				if err != nil {
					return err
				}
			}
			tpl, err := buildGuardedDirWriterEnrollment(ctx, m.srv.Store(), trust, cfg, policy, m.cfg.Garm, m.cfg.Controller, jobs)
			if err != nil {
				return err
			}
			if err := m.srv.RegisterDirLaneTemplate(a.Host, tpl); err != nil {
				return err
			}
			if err := m.srv.RegisterDirLaneProvisioner(peer); err != nil {
				m.srv.RemoveDirLaneTemplate(a.Host, a.GARMPoolID)
				return err
			}
			m.templates[key] = true
		}
	}
	return nil
}

func (m *fleetEnrollmentManager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, closeFn := range m.closes {
		closeFn()
	}
	m.closes = nil
}
