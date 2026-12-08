package incussetup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostbootstrap"
	"golang.org/x/crypto/ssh"
)

const Tier2StorageObservationProtocol = "garm-tier2-storage-observation/v1"
const tier2StorageTTL = 30 * time.Second
const tier2StorageMaxBytes = 32 << 10
const tier2StorageMaxRows = 32

var ErrTier2StorageObservation = errors.New("exact Tier 2 storage inventory could not be established")

var tier2StorageName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,62}$`)
var tier2StorageDatasetComponent = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,62}$`)

// Tier2StorageIntent is review input only. Root storage is never selected
// dynamically from inventory. Reusing existing ZFS storage requires exact
// operator-supplied pool AND dataset GUIDs, not just matching names.
type Tier2StorageIntent struct {
	Driver      string `json:"driver"`
	IncusPool   string `json:"incus_pool,omitempty"`
	ZPool       string `json:"zpool,omitempty"`
	ZPoolGUID   string `json:"zpool_guid,omitempty"`
	Dataset     string `json:"dataset,omitempty"`
	DatasetGUID string `json:"dataset_guid,omitempty"`
}

// Tier2StorageChallenge ties the separate read-only owner to the fresh pinned
// SSH setup observation, including the Incus daemon identity and exact intent.
// It is not authorization to scan disks, load a module, execute commands or
// change host state.
type Tier2StorageChallenge struct {
	Protocol               string `json:"protocol"`
	TargetID               string `json:"target_id"`
	HostSHA256             string `json:"host_sha256"`
	ObservationNonce       string `json:"observation_nonce"`
	RecipeSHA256           string `json:"recipe_sha256"`
	IncusState             string `json:"incus_state"`
	IncusCertificateSHA256 string `json:"incus_certificate_sha256,omitempty"`
	RootDriver             string `json:"root_driver,omitempty"`
	IntentSHA256           string `json:"intent_sha256"`
	NotBeforeUnixMS        int64  `json:"not_before_unix_ms"`
	ExpiresUnixMS          int64  `json:"expires_unix_ms"`
}

type Tier2ZFSObservedDataset struct {
	Name     string `json:"name"`
	GUID     string `json:"guid"`
	Kind     string `json:"kind"` // filesystem, volume
	ReadOnly bool   `json:"read_only"`
}

type Tier2ZFSObservedPool struct {
	Name             string                    `json:"name"`
	GUID             string                    `json:"guid"`
	Health           string                    `json:"health"`
	ReadOnly         bool                      `json:"read_only"`
	DatasetsComplete bool                      `json:"datasets_complete"`
	Datasets         []Tier2ZFSObservedDataset `json:"datasets"`
}

type Tier2IncusRootStorage struct {
	Pool    string `json:"pool"`
	Driver  string `json:"driver"`
	State   string `json:"state"` // created or partial
	Dataset string `json:"dataset,omitempty"`
}

// Tier2StorageInventory describes separately observed properties. Only mark
// importables clear from an independently qualified complete device inventory;
// an empty list of mounted/imported pools alone cannot establish this.
type Tier2StorageInventory struct {
	Tools       string                 `json:"tools"`       // absent, present, partial or unknown
	Module      string                 `json:"module"`      // loaded, unloaded or unknown
	Imported    string                 `json:"imported"`    // complete, partial or unavailable
	Importables string                 `json:"importables"` // clear, detected, partial or not_observed
	Pools       []Tier2ZFSObservedPool `json:"pools"`
	IncusRoot   *Tier2IncusRootStorage `json:"incus_root,omitempty"`
}

type Tier2StorageStatement struct {
	Challenge      Tier2StorageChallenge `json:"challenge"`
	ObservedUnixMS int64                 `json:"observed_unix_ms"`
	Inventory      Tier2StorageInventory `json:"inventory"`
}

type Tier2StorageEnvelope struct {
	Statement Tier2StorageStatement `json:"statement"`
	Signature []byte                `json:"signature"`
}

func (s Tier2StorageStatement) SigningBytes() []byte {
	b, err := json.Marshal(s)
	if err != nil {
		return nil
	}
	return append([]byte(Tier2StorageObservationProtocol+"\x00"), b...)
}

// Tier2StorageWitness is an independently pinned deployment-side read-only
// transport. Configure it outside browser/API input. It must check the exact
// selected target and daemon before signing; never treat SSH's human preview
// or parsed command result alone as permission to sign an inventory.
type Tier2StorageWitness struct {
	PublicKey ed25519.PublicKey
	ExpiresAt time.Time
	Observe   func(context.Context, Tier2StorageChallenge) ([]byte, error)
}

// Tier2StoragePlan is an informational product decision only. There is no
// conversion to an apply request, pool/device path, qualification or Tier 1
// placement authority. No path ever creates, imports, migrates or reformats.
type Tier2StoragePlan struct {
	TargetID               string `json:"target_id"`
	ConfiguredDriver       string `json:"configured_driver,omitempty"`
	RequestedDriver        string `json:"requested_driver"`
	Status                 string `json:"status"`
	Next                   string `json:"next"`
	ImportedPoolCount      int    `json:"imported_pool_count"`
	InventoryVerified      bool   `json:"inventory_verified"`
	AutomaticStorageChange bool   `json:"automatic_storage_change"`
	ZFSScalingQualified    bool   `json:"zfs_scaling_qualified"`
}

// Valid reports immutable configuration shape only; it does not prove that
// the names or IDs identify anything on the selected host.
func (i Tier2StorageIntent) Valid() bool { return validTier2StorageIntent(i) }

// PlanTier2ObservedDriver projects only the driver that an already trusted
// read-only setup report observed. It deliberately cannot accept a filesystem
// inventory or authenticate the supplied report. Deployment callers must use
// the Report returned by Target.Run or InspectWithBridgeDependencyReview, not
// client JSON. Every automatic change/qualification flag remains false.
func PlanTier2ObservedDriver(targetID string, intent Tier2StorageIntent, report Report) (Tier2StoragePlan, error) {
	if !bridgeTargetIDPattern.MatchString(targetID) || !intent.Valid() || !report.valid("inspect", report.Nonce) || !bridgeCanonicalSHA256(report.Nonce) {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	return classifyTier2Storage(targetID, intent, report, nil), nil
}

// InspectTier2Storage composes the existing pinned SSH read-only inspection
// with an optional independently pinned storage owner. It never invokes the
// stock SSH apply recipe or accepts a caller-supplied Report in production.
// Missing/invalid inventory withholds ZFS decisions but does not disable the
// existing stock dir path. No fresh observation means no available plan.
func (t Target) InspectTier2Storage(ctx context.Context, key ssh.Signer, targetID string, intent Tier2StorageIntent, w *Tier2StorageWitness) (Report, Tier2StoragePlan, error) {
	return t.inspectTier2Storage(ctx, targetID, intent, w, time.Now, func(scope context.Context) (Report, error) { return t.Run(scope, key, nil) })
}

func (t Target) inspectTier2Storage(ctx context.Context, targetID string, intent Tier2StorageIntent, w *Tier2StorageWitness, clock func() time.Time, inspect func(context.Context) (Report, error)) (Report, Tier2StoragePlan, error) {
	var empty Tier2StoragePlan
	if ctx == nil || ctx.Err() != nil || !t.Valid() || !bridgeTargetIDPattern.MatchString(targetID) || !validTier2StorageIntent(intent) {
		return Report{}, empty, ErrTier2StorageObservation
	}
	scope, cancel := context.WithTimeout(ctx, tier2StorageTTL)
	defer cancel()
	report, err := inspect(scope)
	if err != nil || scope.Err() != nil {
		return Report{}, empty, ErrTier2StorageObservation
	}
	plan, err := t.observeTier2Storage(scope, targetID, intent, report, w, clock)
	return report, plan, err
}

// ObserveTier2StorageFromInspection reuses the authenticated report from the
// current setup inspection, including an inspection with prerequisite review.
// Only the signed witness can add physical inventory to the logical report.
func (t Target) ObserveTier2StorageFromInspection(ctx context.Context, targetID string, intent Tier2StorageIntent, report Report, w *Tier2StorageWitness) (Tier2StoragePlan, error) {
	return t.observeTier2Storage(ctx, targetID, intent, report, w, time.Now)
}

func (t Target) observeTier2Storage(scope context.Context, targetID string, intent Tier2StorageIntent, report Report, w *Tier2StorageWitness, clock func() time.Time) (Tier2StoragePlan, error) {
	if scope == nil || scope.Err() != nil || !t.Valid() {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	plan, err := PlanTier2ObservedDriver(targetID, intent, report)
	if err != nil {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	if w == nil || w.Observe == nil || len(w.PublicKey) != ed25519.PublicKeySize || bytes.Equal(w.PublicKey, make([]byte, ed25519.PublicKeySize)) {
		return plan, nil
	}
	reviewer, err := ssh.NewPublicKey(w.PublicKey)
	host, _ := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || ssh.FingerprintSHA256(reviewer) == t.AdminFingerprint || ssh.FingerprintSHA256(reviewer) == ssh.FingerprintSHA256(host) {
		return plan, nil
	}
	begin := clock()
	ceiling := earlierTier2Time(begin.Add(tier2StorageTTL), w.ExpiresAt)
	if deadline, ok := scope.Deadline(); ok {
		ceiling = earlierTier2Time(ceiling, deadline)
	}
	if ceiling.UnixMilli() <= begin.UnixMilli() {
		return plan, nil
	}
	ch, ok := tier2StorageChallenge(t, targetID, intent, report, begin, ceiling)
	if !ok {
		return plan, nil
	}
	bounded, stop := context.WithDeadline(scope, ceiling)
	defer stop()
	raw, err := w.Observe(bounded, ch)
	if scope.Err() != nil {
		return Tier2StoragePlan{}, ErrTier2StorageObservation
	}
	if err != nil || bounded.Err() != nil {
		return plan, nil
	}
	inventory, ok := verifyTier2StorageWitness(raw, ch, w.PublicKey, clock())
	if !ok || bounded.Err() != nil {
		return plan, nil
	}
	return classifyTier2Storage(targetID, intent, report, &inventory), nil
}

func earlierTier2Time(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
func tier2StorageDigest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func tier2StorageChallenge(t Target, id string, intent Tier2StorageIntent, report Report, begin, ceiling time.Time) (Tier2StorageChallenge, bool) {
	host, err := hostbootstrap.PublicKey(t.HostKey)
	if err != nil || host.Type() != ssh.KeyAlgoED25519 || !bridgeSSHFingerprint(t.AdminFingerprint) {
		return Tier2StorageChallenge{}, false
	}
	tuple, _ := json.Marshal([]any{Tier2StorageObservationProtocol, id, t.Address, t.Port, t.User, ssh.FingerprintSHA256(host), t.AdminFingerprint})
	intended, _ := json.Marshal(intent)
	return Tier2StorageChallenge{Protocol: Tier2StorageObservationProtocol, TargetID: id, HostSHA256: tier2StorageDigest(tuple),
		ObservationNonce: report.Nonce, RecipeSHA256: RecipeHash(), IncusState: report.State, IncusCertificateSHA256: report.Certificate,
		RootDriver: report.RootStorageDriver, IntentSHA256: tier2StorageDigest(intended), NotBeforeUnixMS: begin.UnixMilli(), ExpiresUnixMS: ceiling.UnixMilli()}, true
}

func verifyTier2StorageWitness(raw []byte, ch Tier2StorageChallenge, key ed25519.PublicKey, now time.Time) (Tier2StorageInventory, bool) {
	var envelope Tier2StorageEnvelope
	if len(raw) == 0 || len(raw) > tier2StorageMaxBytes || len(key) != ed25519.PublicKeySize || json.Unmarshal(raw, &envelope) != nil {
		return Tier2StorageInventory{}, false
	}
	canonical, err := json.Marshal(envelope)
	s := envelope.Statement
	if err != nil || !bytes.Equal(raw, canonical) || s.Challenge != ch || len(envelope.Signature) != ed25519.SignatureSize ||
		!ed25519.Verify(key, s.SigningBytes(), envelope.Signature) || now.UnixMilli() >= ch.ExpiresUnixMS || s.ObservedUnixMS < ch.NotBeforeUnixMS ||
		s.ObservedUnixMS >= ch.ExpiresUnixMS || s.ObservedUnixMS > now.UnixMilli() || !validTier2StorageInventory(s.Inventory, ch) {
		return Tier2StorageInventory{}, false
	}
	return s.Inventory, true
}

func validTier2StorageIntent(in Tier2StorageIntent) bool {
	if in.Driver != "dir" && in.Driver != "zfs" || in.IncusPool != "" && !tier2StorageName.MatchString(in.IncusPool) {
		return false
	}
	none := in.ZPool == "" && in.ZPoolGUID == "" && in.Dataset == "" && in.DatasetGUID == ""
	if in.Driver == "dir" || none {
		return none
	}
	return in.IncusPool != "" && tier2StorageName.MatchString(in.ZPool) && tier2StorageGUID(in.ZPoolGUID) &&
		tier2StorageDataset(in.ZPool, in.Dataset) && tier2StorageGUID(in.DatasetGUID) && in.DatasetGUID != in.ZPoolGUID
}

func tier2StorageGUID(s string) bool {
	id, err := strconv.ParseUint(s, 10, 64)
	return err == nil && id != 0 && strconv.FormatUint(id, 10) == s
}

func tier2StorageDataset(pool, dataset string) bool {
	if dataset == pool {
		return tier2StorageName.MatchString(pool)
	}
	if len(dataset) > 256 || !strings.HasPrefix(dataset, pool+"/") {
		return false
	}
	for _, piece := range strings.Split(strings.TrimPrefix(dataset, pool+"/"), "/") {
		if !tier2StorageDatasetComponent.MatchString(piece) {
			return false
		}
	}
	return true
}
func oneTier2Storage(value string, choices ...string) bool {
	for _, choice := range choices {
		if value == choice {
			return true
		}
	}
	return false
}

func validTier2StorageInventory(in Tier2StorageInventory, ch Tier2StorageChallenge) bool {
	if !oneTier2Storage(in.Tools, "absent", "present", "partial", "unknown") || !oneTier2Storage(in.Module, "loaded", "unloaded", "unknown") ||
		!oneTier2Storage(in.Imported, "complete", "partial", "unavailable") || !oneTier2Storage(in.Importables, "clear", "detected", "partial", "not_observed") ||
		in.Pools == nil || len(in.Pools) > tier2StorageMaxRows {
		return false
	}
	if in.Imported == "unavailable" && len(in.Pools) != 0 || len(in.Pools) > 0 && in.Module != "loaded" ||
		in.Imported == "complete" && (in.Tools != "present" || in.Module != "loaded") {
		return false
	}
	names, ids := map[string]bool{}, map[string]bool{}
	total := 0
	for _, p := range in.Pools {
		if !tier2StorageName.MatchString(p.Name) || names[p.Name] || !tier2StorageGUID(p.GUID) || ids[p.GUID] ||
			!oneTier2Storage(p.Health, "ONLINE", "DEGRADED", "FAULTED", "OFFLINE", "UNAVAIL", "REMOVED", "SUSPENDED", "UNKNOWN") || p.Datasets == nil {
			return false
		}
		names[p.Name], ids[p.GUID] = true, true
		datasets := map[string]bool{}
		for _, ds := range p.Datasets {
			total++
			if total > tier2StorageMaxRows || !tier2StorageDataset(p.Name, ds.Name) || datasets[ds.Name] ||
				!tier2StorageGUID(ds.GUID) || ids[ds.GUID] || !oneTier2Storage(ds.Kind, "filesystem", "volume") {
				return false
			}
			datasets[ds.Name], ids[ds.GUID] = true, true
		}
	}
	if r := in.IncusRoot; r != nil {
		if !tier2StorageName.MatchString(r.Pool) || !rootStorageDriver.MatchString(r.Driver) || !oneTier2Storage(r.State, "created", "partial") ||
			(ch.RootDriver != "" && r.Driver != ch.RootDriver) || ((r.State == "created") != (ch.IncusState == "configured")) {
			return false
		}
		if r.Driver != "zfs" {
			return r.Dataset == ""
		}
		if r.State == "partial" && r.Dataset == "" {
			return true
		}
		first, _, _ := strings.Cut(r.Dataset, "/")
		return tier2StorageName.MatchString(first) && tier2StorageDataset(first, r.Dataset)
	}
	return true
}

func classifyTier2Storage(target string, intent Tier2StorageIntent, r Report, in *Tier2StorageInventory) Tier2StoragePlan {
	p := Tier2StoragePlan{TargetID: target, ConfiguredDriver: r.RootStorageDriver, RequestedDriver: intent.Driver}
	status := func(name, next string) Tier2StoragePlan { p.Status, p.Next = name, next; return p }
	if in != nil {
		p.InventoryVerified = true
		p.ImportedPoolCount = len(in.Pools)
	}
	if r.State == "configured" && r.RootStorageDriver == "" {
		return status("root_driver_unverified", "read_current_incus_root")
	}
	if r.State == "configured" && r.RootStorageDriver != intent.Driver {
		return status("wrong_driver", "keep_existing_storage_and_review_driver_choice")
	}
	if !oneTier2Storage(r.State, "configured", "pristine", "pristine_missing_dnsmasq", "missing") {
		return status("uncertain_topology", "operator_review_no_storage_mutation")
	}
	if intent.Driver == "dir" {
		if r.State == "configured" {
			if intent.IncusPool != "" && (in == nil || in.IncusRoot == nil || in.IncusRoot.Pool != intent.IncusPool) {
				return status("root_pool_unverified", "keep_existing_storage_and_verify_exact_root")
			}
			return status("stock_dir_existing", "keep_existing_stock_dir")
		}
		return status("stock_dir_separate_lane", "continue_stock_dir_review_without_touching_zfs")
	}
	if in == nil {
		return status("zfs_inventory_unverified", "read_pinned_storage_inventory")
	}
	if in.Importables == "detected" {
		return status("zfs_partial_or_importable", "leave_devices_untouched_operator_review")
	}
	if in.Importables == "partial" {
		return status("zfs_uncertain_topology", "verify_device_inventory_before_planning")
	}
	if (in.Tools == "absent" || in.Tools == "present") && in.Module == "unloaded" && in.Imported == "unavailable" && len(in.Pools) == 0 {
		if in.Importables != "clear" {
			return status("zfs_uncertain_topology", "verify_device_inventory_before_planning")
		}
		if r.State == "configured" || in.IncusRoot != nil {
			return status("zfs_partial_or_uncertain", "inspect_missing_root_pool_without_repair")
		}
		if in.Tools == "absent" {
			return status("zfs_no_tools_or_pools", "manual_prerequisite_review")
		}
		return status("zfs_tools_only", "manual_module_and_storage_review")
	}
	if in.Tools != "present" || in.Module != "loaded" || in.Imported != "complete" {
		return status("zfs_partial_or_uncertain", "operator_review_no_storage_mutation")
	}
	if len(in.Pools) == 0 {
		if in.Importables != "clear" {
			return status("zfs_uncertain_topology", "verify_device_inventory_before_planning")
		}
		if r.State == "configured" || in.IncusRoot != nil {
			return status("zfs_partial_or_uncertain", "inspect_missing_root_pool_without_repair")
		}
		return status("zfs_tools_only_no_pools", "operator_select_existing_storage_or_keep_dir")
	}
	if intent.ZPool == "" {
		return status("zfs_existing_unreviewed", "operator_select_exact_pool_and_dataset")
	}
	for _, pool := range in.Pools {
		if pool.Name != intent.ZPool {
			continue
		}
		if pool.GUID != intent.ZPoolGUID {
			return status("zfs_foreign_topology", "leave_foreign_pool_untouched")
		}
		if pool.Health != "ONLINE" || pool.ReadOnly || !pool.DatasetsComplete {
			return status("zfs_partial_or_uncertain", "inspect_original_pool_without_repair")
		}
		for _, ds := range pool.Datasets {
			if ds.Name != intent.Dataset {
				continue
			}
			if ds.GUID != intent.DatasetGUID || ds.Kind != "filesystem" {
				return status("zfs_foreign_topology", "leave_foreign_dataset_untouched")
			}
			if ds.ReadOnly {
				return status("zfs_partial_or_uncertain", "inspect_original_dataset_without_repair")
			}
			root := in.IncusRoot
			if r.State == "configured" && root != nil && root.State == "created" && root.Pool == intent.IncusPool && root.Dataset == intent.Dataset {
				return status("zfs_existing_exact_root", "keep_existing_binding_independent_scaling_qualification_required")
			}
			if r.State == "configured" || root != nil {
				return status("zfs_root_binding_conflict", "keep_existing_root_and_review_exact_binding")
			}
			return status("zfs_existing_pool_not_bound", "review_existing_dataset_and_incus_binding_manually")
		}
		return status("zfs_partial_or_uncertain", "inspect_missing_dataset_without_creating_it")
	}
	return status("zfs_foreign_topology", "leave_foreign_pools_untouched")
}
