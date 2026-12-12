//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"

	"github.com/ShortCipher5/garm-capacity-controller/internal/adminview"
	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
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

// A malformed, ambiguous or unreadable staged file must not masquerade as
// an empty, successfully reloaded directory.
func loadFleetEnrollmentBundles(dash *writerFleetDashboardConfig) ([]fleetEnrollmentBundle, error) {
	if dash == nil || dash.EnrollmentDir == "" {
		return nil, nil
	}
	info, err := os.Lstat(dash.EnrollmentDir)
	if err != nil || !filepath.IsAbs(dash.EnrollmentDir) || filepath.Clean(dash.EnrollmentDir) != dash.EnrollmentDir || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errConfig
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != uint32(os.Geteuid()) {
		return nil, errConfig
	}
	entries, err := os.ReadDir(dash.EnrollmentDir)
	if err != nil || len(entries) > 128 {
		return nil, errConfig
	}
	var out []fleetEnrollmentBundle
	seen, templates, recipes := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".json") {
			continue
		}
		raw, err := securefiles.Read(filepath.Join(dash.EnrollmentDir, name), 1<<20)
		var b fleetEnrollmentBundle
		if err != nil || gatewayrpc.Decode(bytes.NewReader(raw), &b) != nil || b.ID == "" || len(b.ID) > 128 || seen[b.ID] {
			return nil, errConfig
		}
		seen[b.ID] = true
		if len(b.ProfileRecipe) > 0 {
			parsed, err := adminview.ParseBrokerProfileRecipes(append([]byte("["), append(b.ProfileRecipe, ']')...))
			if err != nil || len(parsed) != 1 || recipes[parsed[0].ID] {
				return nil, errConfig
			}
			recipes[parsed[0].ID] = true
			b.parsedRecipe = &parsed[0]
		}
		if b.LaneTemplate != nil {
			pool := b.LaneTemplate.Route.Allocation.GARMPoolID
			if pool == "" || !b.LaneTemplate.LaneTemplateOnly || templates[pool] {
				return nil, errConfig
			}
			templates[pool] = true
		}
		if b.Inventory == nil && b.LaneTemplate == nil && b.parsedRecipe == nil {
			return nil, errConfig
		}
		out = append(out, b)
	}
	return out, nil
}

var errStagedLaneSuspended = errors.New("enrollment approval or template withdrawn")

type installedFleetTemplate struct {
	config  writerGuardedDirConfig
	rollout tier1writer.GuardedDirRolloutPolicy
}

// Static and staged inventory readers must agree on the exact configuration.
// Distinct physical hosts cannot share a machine identity or inventory key.
func (m *fleetEnrollmentManager) inventoryConfigs(bundles []fleetEnrollmentBundle) (map[string]dirinventory.ClientConfig, error) {
	// Readers retained for existing allocations still own their pins. Reserve
	// them without treating a withdrawn bundle as current enrollment evidence.
	known := map[string]dirinventory.ClientConfig{}
	identity, pin := map[string]string{}, map[string]string{}
	reserve := func(host string, c dirinventory.ClientConfig) bool {
		if host == "" || host != c.Host || !isHex32(c.HostIdentitySHA256) || !isHex32(c.ServerSPKI) {
			return false
		}
		if prior, ok := known[host]; ok {
			return prior == c
		}
		if identity[c.HostIdentitySHA256] != "" || pin[c.ServerSPKI] != "" {
			return false
		}
		known[host] = c
		identity[c.HostIdentitySHA256], pin[c.ServerSPKI] = host, host
		return true
	}
	for host, c := range m.hosts {
		if !reserve(host, c) {
			return nil, errConfig
		}
	}
	inventory := map[string]dirinventory.ClientConfig{}
	for host, c := range m.cfg.GuardedDirInventory {
		if !reserve(host, c) {
			return nil, errConfig
		}
		inventory[host] = c
	}
	for _, b := range bundles {
		if c := b.Inventory; c != nil {
			if !reserve(c.Host, *c) {
				return nil, errConfig
			}
			inventory[c.Host] = *c
		}
	}
	for _, b := range bundles {
		if r := b.parsedRecipe; r != nil && r.FirstBirth != nil {
			scope := r.FirstBirth.Host.Scope
			if inventory[scope.Host].HostIdentitySHA256 != scope.HostIdentitySHA256 {
				return nil, errConfig
			}
		}
	}
	return inventory, nil
}

type fleetEnrollmentManager struct {
	mu         sync.Mutex
	srv        *tier1writer.Server
	cfg        writerServeConfig
	reconciler *tier1writer.GuardedDirInventoryReconciler
	jobs       *demandobserver.FleetJobSources
	handler    *adminview.Handler
	hosts      map[string]dirinventory.ClientConfig
	templates  map[string]installedFleetTemplate
	closes     []func()
}

func newFleetEnrollmentManager(srv *tier1writer.Server, cfg writerServeConfig, reconciler *tier1writer.GuardedDirInventoryReconciler, jobs *demandobserver.FleetJobSources, handler *adminview.Handler) *fleetEnrollmentManager {
	return &fleetEnrollmentManager{
		srv: srv, cfg: cfg, reconciler: reconciler, jobs: jobs, handler: handler,
		hosts: map[string]dirinventory.ClientConfig{}, templates: map[string]installedFleetTemplate{},
	}
}

// currentRecipe rejects a removed or ambiguous recipe even if a previous
// directory load retained its reader for an existing allocation.
func (m *fleetEnrollmentManager) currentRecipe(ctx context.Context, id, bootID string) (adminview.BrokerProfileRecipe, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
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
	bundles, err := loadFleetEnrollmentBundles(dash)
	if err != nil {
		return adminview.BrokerProfileRecipe{}, false
	}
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
		inventory, err := m.inventoryConfigs(bundles)
		if err != nil || m.reconciler == nil || inventory[scope.Host].HostIdentitySHA256 != scope.HostIdentitySHA256 {
			return adminview.BrokerProfileRecipe{}, false
		}
		if _, static := m.cfg.GuardedDirInventory[scope.Host]; !static && m.hosts[scope.Host] != inventory[scope.Host] {
			return adminview.BrokerProfileRecipe{}, false
		}
		if bootID != "" && !m.reconciler.VerifyEnrollmentHost(ctx, scope.Host, scope.HostIdentitySHA256, bootID) {
			return adminview.BrokerProfileRecipe{}, false
		}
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
	approvals, approvalErr := loadFleetJobApprovals(m.cfg.FleetDashboard)
	bundles, bundleErr := loadFleetEnrollmentBundles(m.cfg.FleetDashboard)
	staged := map[string]*writerGuardedDirConfig{}
	for _, b := range bundles {
		if b.LaneTemplate != nil {
			staged[b.LaneTemplate.Route.Allocation.GARMPoolID] = b.LaneTemplate
		}
	}
	// A failed reload never lifts a previous suspension. Withdrawal of an
	// independent approval must still take effect during a staging error.
	var restore []string
	withdrawn := false
	for pool, t := range m.templates {
		policy, _, err := m.laneAuthority(t.config, approvals, false)
		denied := approvalErr != nil || err != nil || policy == nil || !reflect.DeepEqual(t.rollout, *policy)
		if bundleErr != nil && !denied {
			continue
		}
		suspended := denied || !reflect.DeepEqual(staged[pool], &t.config)
		if suspended {
			m.srv.SetDirLaneSuspended(pool, true)
			withdrawn = true
		} else {
			restore = append(restore, pool)
		}
	}
	if approvalErr != nil {
		return approvalErr
	}
	if bundleErr != nil {
		return bundleErr
	}
	inventory, err := m.inventoryConfigs(bundles)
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
	for host, c := range inventory {
		if _, static := m.cfg.GuardedDirInventory[host]; static {
			continue
		}
		if _, loaded := m.hosts[host]; loaded {
			continue
		}
		if m.reconciler == nil {
			return errConfig
		}
		client, err := c.Open()
		if err != nil {
			return err
		}
		if err := m.reconciler.RegisterHost(host, client.Inventory); err != nil {
			client.Close()
			return err
		}
		m.hosts[host] = c
		m.closes = append(m.closes, client.Close)
	}
	if len(recipes) > 0 && m.handler != nil {
		if err := m.handler.AddFleetProfileRecipes(recipes); err != nil {
			return err
		}
	}
	var trust *tls.Config
	for _, b := range bundles {
		if b.LaneTemplate != nil {
			cfg := *b.LaneTemplate
			if !cfg.LaneTemplateOnly {
				return errConfig
			}
			a := cfg.Route.Allocation
			if _, ok := m.templates[a.GARMPoolID]; ok {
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
			m.templates[a.GARMPoolID] = installedFleetTemplate{config: cfg, rollout: *policy}
		}
	}
	for _, pool := range restore {
		m.srv.SetDirLaneSuspended(pool, false)
	}
	if withdrawn {
		return errStagedLaneSuspended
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
