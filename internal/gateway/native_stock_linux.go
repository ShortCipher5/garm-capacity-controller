//go:build linux

package gateway

import (
	"context"
	"reflect"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecontroller"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockjit"
	common "github.com/cloudbase/garm-provider-common/params"
)

// NativeStockPool is server-owned configuration. Neither metadata origins,
// native policy, owner credentials nor image descriptors come from provider JSON.
type NativeStockPool struct {
	Metadata  *stockjit.Client
	Ownership stockidentity.Configuration
	Hosts     map[string]nativecontroller.Configuration
}
type nativeStockHost struct {
	coordinator *nativecontroller.Coordinator
	policy      nativeapi.Policy
	binding     int64
}
type nativeStockPool struct {
	metadata  *stockjit.Client
	ownership stockidentity.Configuration
	authority admission.StockProviderAuthority
	hosts     map[string]nativeStockHost
}

// NativeStock is a concrete create-only bridge, separate from Facade's prepared
// and direct-Incus contracts. It cannot authorize native deletion or release.
type NativeStock struct {
	store            *admission.SQLiteStore
	controller       string
	pools            map[string]nativeStockPool
	guarded          bool
	activeWriter     bool
	installedCustody bool
}

// NewActiveGuardedNativeStock constructs the Tier 1 guarded bridge strictly on
// an activated v33 canonical active writer ledger (never an offline file and
// never an ordinary v32 OpenRuntimeSQLite handle). This constructor allows
// exercising the ledger in isolation. The installed writer must also prove
// custody with NewInstalledActiveGuardedNativeStock.
func NewActiveGuardedNativeStock(ctx context.Context, store *admission.SQLiteStore, controller string, pools map[string]NativeStockPool) (*NativeStock, error) {
	return buildNativeStock(ctx, store, controller, pools, true, true)
}

// NewGuardedNativeStock constructs the Tier 1 bridge requiring the additive
// owner-epoch, pre-CREATE intent, and physical kernel/storage binding journal
// and pinning an explicit live owner epoch on every enrolled host coordinator.
func NewGuardedNativeStock(ctx context.Context, store *admission.SQLiteStore, controller string, pools map[string]NativeStockPool) (*NativeStock, error) {
	return buildNativeStock(ctx, store, controller, pools, true, false)
}

func NewNativeStock(ctx context.Context, store *admission.SQLiteStore, controller string, pools map[string]NativeStockPool) (*NativeStock, error) {
	return buildNativeStock(ctx, store, controller, pools, false, false)
}

func buildNativeStock(ctx context.Context, store *admission.SQLiteStore, controller string, pools map[string]NativeStockPool, requireGuarded, requireActiveWriter bool) (*NativeStock, error) {
	if store == nil || controller == "" || len(pools) == 0 {
		return nil, ErrPolicy
	}
	if requireActiveWriter {
		if !requireGuarded || !store.ActiveTier1WriterBound() || store.CheckBrokerAuthority(ctx) != nil {
			return nil, ErrPolicy
		}
	} else {
		if store.RuntimeLineageBound() || store.CheckOfflineBroker(ctx) != nil {
			return nil, ErrPolicy
		}
	}
	// The bridge publishes original identity, so the exact private handle
	// journal must already exist. It is never installed implicitly here.
	if store.CheckOfflineStockCreateHandleJournal(ctx) != nil {
		return nil, ErrPolicy
	}
	if requireGuarded && store.CheckGuardedStockTier1Journal(ctx) != nil {
		return nil, ErrPolicy
	}
	profiles, e := store.CurrentBrokerPoolProfiles(ctx)
	if e != nil {
		return nil, ErrUnavailable
	}
	f := &NativeStock{store: store, controller: controller, pools: map[string]nativeStockPool{}, guarded: requireGuarded, activeWriter: requireActiveWriter}
	for id, config := range pools {
		profile, ok := profiles[id]
		if !ok || profile.Authority.Controller != controller || config.Metadata == nil || !config.Metadata.AuthorizesControllerPool(controller, id) || config.Metadata.ConfiguredSourceIdentity() != profile.SourceIdentity || len(config.Hosts) != len(profile.Domains) {
			return nil, ErrPolicy
		}
		if config.Ownership.Pool != id || config.Ownership.Provider != profile.Authority.ProviderName || config.Ownership.TLS == nil || config.Ownership.TLS.RootCAs == nil {
			return nil, ErrPolicy
		}
		managed := config.Ownership.ManagedServerKeyPin != ""
		if managed {
			if config.Ownership.Token != "" || config.Ownership.ManagedControllerID != controller || len(config.Ownership.TLS.Certificates) != 1 {
				return nil, ErrPolicy
			}
		} else if config.Ownership.ManagedControllerID != "" || len(config.Ownership.TLS.Certificates) != 0 {
			return nil, ErrPolicy
		}
		observed, e := stockidentity.Observe(ctx, config.Ownership)
		if e != nil || observed.SourceIdentity() != profile.SourceIdentity || observed.Facts().Repository != profile.Repository || observed.Facts().Fingerprint() != profile.PoolFingerprint {
			return nil, ErrPolicy
		}
		ownership := config.Ownership
		ownership.TLS = config.Ownership.TLS.Clone()
		ownership.TLS.RootCAs = config.Ownership.TLS.RootCAs.Clone()
		p := nativeStockPool{metadata: config.Metadata, ownership: ownership, authority: profile.Authority, hosts: map[string]nativeStockHost{}}
		for _, domain := range profile.Domains {
			host, ok := config.Hosts[domain.Host]
			if !ok || host.DomainBindingSequence != domain.Sequence || host.Policy.Digest() != domain.PolicyDigest || host.Policy.DomainID() != domain.DomainID || !host.Policy.Protected() {
				return nil, ErrPolicy
			}
			if _, ok := host.Policy.ProtectedImage(id); !ok {
				return nil, ErrPolicy
			}
			if host.Store != nil && host.Store != store {
				return nil, ErrPolicy
			}
			host.Store = store
			if requireGuarded {
				host.RequireOwnerEpoch = true
				if store.CheckGuardedStockTier1Journal(ctx) != nil {
					return nil, ErrPolicy
				}
			} else if host.RequireOwnerEpoch || host.Custodian != nil || host.Owner.ExpectedOwnerEpoch != "" || host.Owner.ExpectedOwnerScope != "" {
				if store.CheckGuardedStockTier1Journal(ctx) != nil {
					return nil, ErrPolicy
				}
			}
			c, e := nativecontroller.New(ctx, host)
			if e != nil {
				return nil, ErrUnavailable
			}
			p.hosts[domain.Host] = nativeStockHost{c, host.Policy, domain.Sequence}
		}
		f.pools[id] = p
	}
	return f, nil
}
func (f *NativeStock) AuthorizesStockScope(controller, pool string) bool {
	if f == nil {
		return false
	}
	_, ok := f.pools[pool]
	return controller == f.controller && ok
}
func (f *NativeStock) RuntimeOriginalPreparationRequired() bool {
	return f == nil || f.store == nil || (f.store.RuntimeLineageBound() && !(f.activeWriter && f.store.ActiveTier1WriterBound()))
}

// Guarded reports whether this facade was constructed via NewGuardedNativeStock
// or NewActiveGuardedNativeStock with the Tier 1 guarded lifecycle.
func (f *NativeStock) Guarded() bool {
	return f != nil && f.guarded
}

// ActiveGuarded reports whether this facade is bound to the canonical active
// v33 Tier 1 writer ledger.
func (f *NativeStock) ActiveGuarded() bool {
	return f != nil && f.guarded && f.activeWriter && f.store != nil && f.store.ActiveTier1WriterBound()
}

func (f *NativeStock) checkAuthority(ctx context.Context) error {
	if f == nil || f.store == nil || f.RuntimeOriginalPreparationRequired() {
		return ErrUnavailable
	}
	if f.activeWriter {
		if err := f.store.CheckBrokerAuthority(ctx); err != nil {
			return ErrUnavailable
		}
		return nil
	}
	if err := f.store.CheckOfflineBroker(ctx); err != nil {
		return ErrUnavailable
	}
	return nil
}

func (f *NativeStock) CreateStockProvider(ctx context.Context, b common.BootstrapInstance, authority admission.StockProviderAuthority) (common.ProviderInstance, error) {
	empty := common.ProviderInstance{}
	if f.checkAuthority(ctx) != nil {
		return empty, ErrUnavailable
	}
	route, ok := f.pools[b.PoolID]
	if !ok || authority != route.authority || authority.Controller != f.controller || b.OSType != common.Linux || !b.JitConfigEnabled || b.UserDataOptions.EnableBootDebug || len(b.UserDataOptions.ExtraPackages) != 0 || len(b.SSHKeys) != 0 {
		return empty, ErrPolicy
	}
	digest, e := StockCommandDigest(f.controller, authority.ProviderName, b)
	if e != nil {
		return empty, ErrPolicy
	}
	// Classify the durable claim before any source read or dispatch. A
	// committed, unresolved or conflicting attempt is never another CREATE and
	// never a live Running claim from history: stock GARM persists the CREATE
	// response verbatim, and current identity/liveness cannot be authenticated
	// here. The charge is retained; a committed handle stays retrievable only
	// through the authorized recovery read. No same-name substitute is used.
	requestKey := key(f.controller, b.PoolID, b.Name)
	if f.guarded {
		attempt, _, _, err := f.store.ClassifyGuardedStockCreate(ctx, requestKey, authority, digest)
		if err != nil || attempt != admission.GuardedStockCreateAbsent {
			return empty, ErrUnavailable
		}
	} else {
		attempt, _, err := f.store.ClassifyOfflineProtectedStockCreate(ctx, requestKey, authority, digest)
		if err != nil || attempt != admission.OfflineStockCreateAbsent {
			return empty, ErrUnavailable
		}
	}
	state, e := f.store.ReadBrokerGrantState(ctx)
	if e != nil {
		return empty, ErrUnavailable
	}
	profile, ok := state.PoolProfiles[b.PoolID]
	if !ok || profile.Authority != authority || profile.SourceIdentity != route.metadata.ConfiguredSourceIdentity() || profile.Execution.Flavor != b.Flavor || profile.Execution.Image != b.Image || profile.Execution.Arch != string(b.OSArch) || len(profile.Domains) != len(route.hosts) {
		return empty, ErrPolicy
	}
	hosts := make([]string, 0, len(profile.Domains))
	var imageSet bool
	var imagePolicy nativeapi.Policy
	for _, domain := range profile.Domains {
		host, ok := route.hosts[domain.Host]
		if !ok || host.binding != domain.Sequence || host.policy.Digest() != domain.PolicyDigest || host.policy.DomainID() != domain.DomainID {
			return empty, ErrPolicy
		}
		image, ok := host.policy.ProtectedImage(b.PoolID)
		if !ok {
			return empty, ErrPolicy
		}
		if imageSet {
			first, _ := imagePolicy.ProtectedImage(b.PoolID)
			if !reflect.DeepEqual(first, image) {
				return empty, ErrPolicy
			}
		} else {
			imagePolicy = host.policy
			imageSet = true
		}
		hosts = append(hosts, domain.Host)
	}
	image, ok := imagePolicy.ProtectedImage(b.PoolID)
	if !ok {
		return empty, ErrPolicy
	}
	// Fetch authentic credentials before charging/dispatch. Failure does not create
	// a stopped guest with a fabricated or unusable protected bootstrap payload.
	source, e := route.metadata.FetchProtected(ctx, f.controller, b, image, route.ownership)
	if e != nil || !source.Valid() || source.Instance().SourceIdentity() != profile.SourceIdentity || source.Instance().Facts().Repository != profile.Repository || source.Instance().Facts().Provider != authority.ProviderName {
		return empty, ErrUnavailable
	}
	execution := profile.Execution
	execution.Name = b.Name
	plan, e := f.store.AdmitStockProviderPlacement(ctx, admission.PlacementRequest{Key: key(f.controller, b.PoolID, b.Name), Pool: b.PoolID, Resources: profile.Resources, Execution: execution, Hosts: hosts, Strategy: "first_fit"}, authority, digest)
	if e != nil {
		return empty, ErrUnavailable
	}
	binding, e := f.store.LookupHostBinding(ctx, plan.Request.Host)
	if e != nil {
		return empty, ErrUnavailable
	}
	host, ok := route.hosts[plan.Request.Host]
	if !ok {
		return empty, ErrUnavailable
	}
	var result admission.StockCreateHandleRecord
	_, hasEpoch := host.coordinator.BoundOwnerEpoch()
	if f.guarded || hasEpoch {
		guardedResult, err := host.coordinator.ExecuteGuardedOriginal(ctx, plan, binding, authority, digest, source)
		if err != nil {
			return empty, ErrUnavailable
		}
		result = guardedResult.Handle
	} else {
		result, e = host.coordinator.ExecuteProtectedOriginal(ctx, plan, binding, authority, digest, source)
		if e != nil {
			// A concurrent identical command claimed the one-shot dispatch first.
			// This caller's CREATE never ran, so it has no live result to report:
			// refuse rather than present the other attempt's history as Running.
			return empty, ErrUnavailable
		}
	}
	// Only the attempt that just executed the protected sequence may report a
	// live CREATE result. The opaque original handle is published because its
	// binding committed in the same transaction as that confirmation.
	instance, ok := originalStockInstance(b, result, authority)
	if !ok {
		return empty, ErrUnavailable
	}
	return instance, nil
}

// originalStockInstance publishes the committed opaque original handle, never
// a runner name. The handle is an index into durable original identity; it is
// not proof that the instance is still running and grants no DELETE authority.
func originalStockInstance(b common.BootstrapInstance, record admission.StockCreateHandleRecord, authority admission.StockProviderAuthority) (common.ProviderInstance, bool) {
	if record.Handle.String() == "" || record.NativeName != b.Name || record.Authority != authority {
		return common.ProviderInstance{}, false
	}
	return common.ProviderInstance{ProviderID: record.Handle.String(), Name: b.Name, OSType: common.Linux, OSArch: b.OSArch, Status: common.InstanceRunning}, true
}

func (f *NativeStock) AuthorizesStockAuthority(authority admission.StockProviderAuthority) bool {
	if f == nil {
		return false
	}
	route, ok := f.pools[authority.PoolID]
	return ok && route.authority == authority
}

// RecoverStockProviderCreate reconciles a previously admitted guarded CREATE
// after controller restart or lost acknowledgment against the same live owner
// incarnation without re-reading single-use JIT metadata or issuing a second
// CREATE. Unreconcilable attempts stay charged and blocked.
func (f *NativeStock) RecoverStockProviderCreate(ctx context.Context, b common.BootstrapInstance, authority admission.StockProviderAuthority) (admission.GuardedStockCreateRecord, error) {
	if f == nil || !f.guarded || f.checkAuthority(ctx) != nil || f.store.CheckGuardedStockTier1Journal(ctx) != nil {
		return admission.GuardedStockCreateRecord{}, ErrUnavailable
	}
	route, ok := f.pools[b.PoolID]
	if !ok || authority != route.authority || authority.Controller != f.controller {
		return admission.GuardedStockCreateRecord{}, ErrPolicy
	}
	digest, err := StockCommandDigest(f.controller, authority.ProviderName, b)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, ErrPolicy
	}
	requestKey := key(f.controller, b.PoolID, b.Name)
	attempt, committed, intent, err := f.store.ClassifyGuardedStockCreate(ctx, requestKey, authority, digest)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, ErrUnavailable
	}
	hostName := intent.Host
	if attempt == admission.GuardedStockCreateCommitted {
		hostName = committed.Physical.Host
	}
	host, ok := route.hosts[hostName]
	if !ok || host.coordinator == nil {
		return admission.GuardedStockCreateRecord{}, ErrUnavailable
	}
	recovered, err := host.coordinator.RecoverGuardedOriginal(ctx, requestKey, authority, digest)
	if err != nil {
		return admission.GuardedStockCreateRecord{}, ErrUnavailable
	}
	return recovered, nil
}
