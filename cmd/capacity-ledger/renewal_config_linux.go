//go:build linux

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dirroster"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type roleFiles struct {
	Previous  string `json:"previous"`
	Installed string `json:"installed"`
}

// Walk tokens to reject duplicate keys before comparing. Preserve number
// spelling, array order and all non-pin fields including the workflow policy.
func roleDocument(raw []byte, changes map[string]string) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var value func(string, int) (any, error)
	value = func(field string, depth int) (any, error) {
		if depth > 64 {
			return nil, admission.ErrRenewal
		}
		t, err := d.Token()
		if err != nil {
			return nil, err
		}
		switch t {
		case json.Delim('{'):
			obj := map[string]any{}
			keys := map[string]bool{}
			for d.More() {
				k, e := d.Token()
				key, ok := k.(string)
				if e != nil || !ok {
					return nil, admission.ErrRenewal
				}
				lower := strings.ToLower(key)
				if keys[lower] {
					return nil, admission.ErrRenewal
				}
				keys[lower] = true
				v, e := value(key, depth+1)
				if e != nil {
					return nil, e
				}
				obj[key] = v
			}
			end, e := d.Token()
			if e != nil || end != json.Delim('}') {
				return nil, admission.ErrRenewal
			}
			return obj, nil
		case json.Delim('['):
			arr := []any{}
			for d.More() {
				v, e := value(field, depth+1)
				if e != nil {
					return nil, e
				}
				arr = append(arr, v)
			}
			end, e := d.Token()
			if e != nil || end != json.Delim(']') {
				return nil, admission.ErrRenewal
			}
			return arr, nil
		}
		if changes != nil {
			if t == json.Number("1") && (field == "expected_generation" || field == "writer_generation") {
				return json.Number("2"), nil
			}
			if str, ok := t.(string); ok {
				if next, found := changes[str]; found {
					if strings.HasSuffix(field, "_leaf") || strings.HasSuffix(field, "_leaf_fingerprint") || field == "client_fingerprint" || field == "writer_authority_id" || field == "dir_lane_provisioners" || field == "provider_fingerprints" || field == "source_fingerprints" || field == "provider_inspection_fingerprint" {
						return next, nil
					}
					if next != str {
						return nil, admission.ErrRenewal
					}
				}
			}
		}
		return t, nil
	}
	doc, err := value("", 0)
	obj, ok := doc.(map[string]any)
	if err != nil || !ok || len(obj) == 0 {
		return nil, admission.ErrRenewal
	}
	if _, e := d.Token(); e != io.EOF {
		return nil, admission.ErrRenewal
	}
	return doc, nil
}

func (c renewalConfig) checkFiles(p admission.DIRRenewalPlan, draft map[string]any) error {
	hashes := map[string][2]string{}
	changes := map[string]string{}
	for _, pin := range p.Pins {
		changes[pin.Previous] = pin.Installed
	}
	for role, files := range c.Files {
		prev, err := securefiles.Read(files.Previous, 1<<20)
		if err != nil {
			return err
		}
		installed, err := securefiles.Read(files.Installed, 1<<20)
		if err != nil {
			return err
		}
		hashes[role] = [2]string{fmt.Sprintf("%x", sha256.Sum256(prev)), fmt.Sprintf("%x", sha256.Sum256(installed))}
		if admission.IsHostHeldObserverAlias(role) {
			if draft != nil || !c.checkHeldHostObserverManifest(role, prev, installed, p) {
				return admission.ErrRenewal
			}
			continue
		}
		if role == "gateway" && p.PostTerminalHeldGateway != nil {
			if draft != nil || !c.checkHeldGatewayFiles(prev, installed, p) {
				return admission.ErrRenewal
			}
			continue
		}
		if role == "central-held" && p.PostTerminalHeldGateway != nil {
			if draft != nil || !c.checkHeldCentralCustodyManifest(prev, installed, p) {
				return admission.ErrRenewal
			}
			continue
		}
		expected, e := roleDocument(prev, changes)
		if role == "external-trust/upstream-stock-ingress" || (role == admission.PublicWebhookRenewalRole && p.PostTerminalPublicWebhookChain != nil) {
			if role == "external-trust/upstream-stock-ingress" && !c.checkOmittedMetadataCallbackRole(prev, installed, p) {
				return admission.ErrRenewal
			}
			expected, e = postTerminalTrustRecipe(prev, p)
		}
		if draft != nil {
			if e != nil || !bytes.Equal(prev, installed) {
				return admission.ErrRenewal
			}
			draft[role] = expected
			installed, err = json.Marshal(expected)
			if err != nil {
				return err
			}
		}
		current, err := roleDocument(installed, nil)
		if e != nil || err != nil || !reflect.DeepEqual(expected, current) || !c.serviceScope(role, prev, p, false) || !c.serviceScope(role, installed, p, true) {
			return admission.ErrRenewal
		}
	}
	if renewalHash(hashes) != p.InstallationSHA {
		return admission.ErrRenewal
	}
	return nil
}

// A matching digest alone does not prove that a claimed leaf/CA path
// is referenced by the old configuration. Cite each exact snapshot alias,
// digest, and JSON field. No arbitrary scope/path substitutions.
func (c renewalConfig) verifyRoleSourceSnapshots(hashes map[string][2]string) bool {
	docs := map[string]any{}
	for _, ref := range c.PostTerminalRoleSources {
		pair, ok := hashes[ref.SnapshotAlias]
		if !ok || pair[0] != ref.ConfigSHA256 {
			return false
		}
		doc, ok := docs[ref.SnapshotAlias]
		if !ok {
			raw, e := securefiles.Read(c.Files[ref.SnapshotAlias].Previous, 1<<20)
			if e != nil || fmt.Sprintf("%x", sha256.Sum256(raw)) != pair[0] {
				return false
			}
			doc, e = roleDocument(raw, nil)
			if e != nil {
				return false
			}
			docs[ref.SnapshotAlias] = doc
		}
		if ref.Reference != "" && ref.Reference != admission.HostHeldObserverReference {
			if !c.heldGatewayPinSource(doc, ref) {
				return false
			}
			continue
		}
		if !roleSourceValue(doc, ref) {
			return false
		}
	}
	return len(c.PostTerminalRoleSources) > 0
}

func sourceValue(doc any, field string) (string, bool) {
	if !strings.HasPrefix(field, "/") {
		return "", false
	}
	value := doc
	for _, segment := range strings.Split(strings.TrimPrefix(field, "/"), "/") {
		for i := 0; i < len(segment); i++ {
			if segment[i] == '~' {
				if i+1 >= len(segment) || segment[i+1] != '0' && segment[i+1] != '1' {
					return "", false
				}
				i++
			}
		}
		segment = strings.ReplaceAll(strings.ReplaceAll(segment, "~1", "/"), "~0", "~")
		switch v := value.(type) {
		case map[string]any:
			var ok bool
			value, ok = v[segment]
			if !ok {
				return "", false
			}
		case []any:
			index, e := strconv.Atoi(segment)
			if e != nil || strconv.Itoa(index) != segment || index < 0 || index >= len(v) {
				return "", false
			}
			value = v[index]
		default:
			return "", false
		}
	}
	raw, ok := value.(string)
	if !ok || raw == "" || strings.ContainsRune(raw, 0) {
		return "", false
	}
	return raw, true
}

func roleSourceValue(doc any, ref admission.PostTerminalRoleSource) bool {
	raw, ok := sourceValue(doc, ref.ConfigField)
	if !ok {
		return false
	}
	if filepath.IsAbs(raw) {
		return ref.ConfigBaseDir == "" && filepath.Clean(raw) == raw && raw == ref.CertificatePath
	}
	if ref.ConfigBaseDir == "" || !filepath.IsAbs(ref.ConfigBaseDir) || filepath.Clean(ref.ConfigBaseDir) != ref.ConfigBaseDir || filepath.Clean(raw) != raw || raw == ".." || strings.HasPrefix(raw, "../") {
		return false
	}
	joined := filepath.Join(ref.ConfigBaseDir, raw)
	return joined == ref.CertificatePath
}

// Exact ingress trust recipe transition is disjoint from the service pin
// rewrite: only the two named root JSON fields may change. Endpoint, scope,
// listeners, private routes, and everything else remain byte-value identical.
func postTerminalTrustRecipe(previous []byte, p admission.DIRRenewalPlan) (any, error) {
	if p.PostTerminal == nil || len(p.PostTerminalTrustPins) != 1 {
		return nil, admission.ErrRenewal
	}
	pin := p.PostTerminalTrustPins[0]
	doc, e := roleDocument(previous, nil)
	obj, ok := doc.(map[string]any)
	if e != nil || !ok || obj["StockCertificate"] != pin.PreviousConfigCertificatePath || obj["StockFingerprint"] != pin.Previous || obj["Upstream"] != pin.Endpoint || obj["ExpiresAt"] != pin.PreviousIngressExpiresAt.UTC().Format(time.RFC3339) {
		return nil, admission.ErrRenewal
	}
	obj["ExpiresAt"] = pin.IngressExpiresAt.UTC().Format(time.RFC3339)
	obj["StockCertificate"] = pin.InstalledConfigCertificatePath
	obj["StockFingerprint"] = pin.Installed
	return obj, nil
}

// Review both service configurations against the enrolled paired activation.
// A syntactically correct pair of unrelated snapshots cannot stand in for them.
func (c renewalConfig) serviceScope(role string, raw []byte, p admission.DIRRenewalPlan, next bool) bool {
	spec, generation := p.Original.Spec, p.Authority.Generation
	if next {
		spec, generation = p.Next, p.NextGeneration
	}
	leaf := func(name string) string {
		for _, pin := range p.Pins {
			if pin.Role == name {
				if next {
					return pin.Installed
				}
				return pin.Previous
			}
		}
		return ""
	}
	switch role {
	case "external-trust/upstream-stock-ingress", admission.PublicWebhookRenewalRole:
		if p.PostTerminal == nil || len(p.PostTerminalTrustPins) != 1 {
			return false
		}
		pin := p.PostTerminalTrustPins[0]
		if role == admission.PublicWebhookRenewalRole && p.PostTerminalPublicWebhookChain == nil {
			return false
		}
		sha := fmt.Sprintf("%x", sha256.Sum256(raw))
		if !next && sha != pin.PreviousConfigSHA256 || next && sha != pin.InstalledConfigSHA256 {
			return false
		}
		var config struct{ Controller, Upstream, StockCertificate, StockFingerprint string }
		if json.Unmarshal(raw, &config) != nil || config.Controller != spec.ControllerID || config.Upstream != pin.Endpoint {
			return false
		}
		if next {
			return config.StockCertificate == pin.InstalledConfigCertificatePath && config.StockFingerprint == pin.Installed
		}
		return config.StockCertificate == pin.PreviousConfigCertificatePath && config.StockFingerprint == pin.Previous
	case "writer":
		var w struct {
			Controller string                               `json:"controller"`
			Birth      []string                             `json:"dir_lane_provisioners"`
			Inventory  map[string]dirinventory.ClientConfig `json:"guarded_dir_inventory"`
			Routes     []struct {
				Template   bool                       `json:"lane_template_only"`
				Retained   bool                       `json:"retained_only"`
				Commission dircommission.ReaderConfig `json:"initial_commissioning"`
				Route      admission.GuardedDirRoute  `json:"route"`
			} `json:"guarded_dir"`
		}
		if json.Unmarshal(raw, &w) != nil || w.Controller != spec.ControllerID || len(w.Birth) != 2 || len(w.Inventory) != 2 || len(w.Routes) != 2 {
			return false
		}
		seen := map[string]bool{}
		for _, r := range w.Routes {
			sc := r.Commission.Scope
			b, ok := spec.PendingBirthScope(sc.PoolID)
			a := r.Route.Allocation
			i := w.Inventory[sc.Host]
			if !ok || seen[sc.PoolID] || !r.Template || r.Retained || !slices.Contains(w.Birth, b.BirthClientLeaf) ||
				sc != b.Scope || r.Commission.ServerSPKI != b.CommissionerSPKI || i.Host != sc.Host || i.HostIdentitySHA256 != sc.HostIdentitySHA256 ||
				a.Controller != sc.Controller || a.Host != sc.Host || a.GARMPoolID != sc.PoolID || a.GroupID != sc.GroupID || a.RepositoryID != sc.RepositoryID ||
				a.ID != "" || a.RequestKey != "" {
				return false
			}
			seen[sc.PoolID] = true
			for _, l := range c.Recipe.Lanes {
				if l.Commission.Scope.PoolID == sc.PoolID && (r.Commission.Endpoint != l.Commission.Endpoint || i.Endpoint != l.Inventory.Endpoint || i.ServerSPKI != l.Inventory.ServerSPKI) {
					return false
				}
			}
		}
	case "gateway":
		var g struct {
			Controller  string                             `json:"controller"`
			Authorities []admission.StockProviderAuthority `json:"stock_provider_scopes"`
			Writer      struct {
				Lineage       string   `json:"expected_lineage_id"`
				Qualification string   `json:"expected_qualification_id"`
				Generation    uint64   `json:"expected_generation"`
				Server        string   `json:"server_leaf_fingerprint"`
				Pools         []string `json:"guarded_dir_lane_pools"`
			} `json:"active_tier1_writer"`
		}
		if json.Unmarshal(raw, &g) != nil || g.Controller != spec.ControllerID || len(g.Authorities) != 2 || len(g.Writer.Pools) != 2 ||
			g.Writer.Lineage != spec.LineageID || g.Writer.Qualification != spec.QualificationID || g.Writer.Generation != generation || g.Writer.Server != spec.WriterAuthorityID {
			return false
		}
		seen := map[string]bool{}
		for _, a := range g.Authorities {
			b, ok := spec.PendingBirthScope(a.PoolID)
			if !ok || seen[a.PoolID] || a != b.Authority || !slices.Contains(g.Writer.Pools, a.PoolID) {
				return false
			}
			seen[a.PoolID] = true
		}
	default:
		kind, pool, ok := strings.Cut(role, "/")
		if !ok || kind != "reader" && kind != "birth" {
			return true
		}
		b, ok := spec.PendingBirthScope(pool)
		if !ok {
			return false
		}
		sc := b.Scope
		if kind == "reader" {
			var reader struct {
				Host     string `json:"host"`
				Identity string `json:"host_identity_sha256"`
				Leaf     string `json:"reader_leaf"`
			}
			return json.Unmarshal(raw, &reader) == nil && reader.Host == sc.Host && reader.Identity == sc.HostIdentitySHA256 && reader.Leaf == leaf(role)
		}
		var host struct {
			Storage    dircustody.AllocateSpec `json:"storage"`
			Repo       int64                   `json:"repository_numeric_id"`
			Onboarding string                  `json:"onboarding_sha256"`
			Writer     struct {
				Server  string `json:"server_leaf_fingerprint"`
				Lineage string `json:"expected_lineage_id"`
			} `json:"writer"`
			Initial struct {
				Birth    string `json:"birth_client_leaf"`
				Observer string `json:"observer_leaf"`
				Identity string `json:"host_identity_sha256"`
				Client   string `json:"future_owner_client_leaf"`
				Server   string `json:"future_owner_server_leaf"`
			} `json:"initial_commissioning"`
		}
		if json.Unmarshal(raw, &host) != nil {
			return false
		}
		a, i := host.Storage, host.Initial
		return host.Repo == sc.RepositoryNumericID && host.Onboarding == sc.OnboardingSHA256 &&
			host.Writer.Server == spec.WriterAuthorityID && (host.Writer.Lineage == "" || host.Writer.Lineage == spec.LineageID) &&
			i.Birth == sc.BirthClientLeaf && i.Observer == leaf("observer/"+pool) && i.Identity == sc.HostIdentitySHA256 && i.Client == sc.OwnerClientLeaf && i.Server == sc.OwnerServerLeaf &&
			a.Controller == sc.Controller && a.Host == sc.Host && a.GARMPoolID == pool && a.GroupID == sc.GroupID && a.RepositoryID == sc.RepositoryID &&
			a.DomainID == sc.DomainID && a.PolicyDigest == sc.PolicyDigest && a.NativeServerKey == sc.NativeServerKey && a.OwnerScopeSHA256 == sc.OwnerScopeSHA256 && a.OwnerIncarnation == sc.OwnerIncarnation
	}
	return true
}

type hostReview struct {
	Record dircustody.HostCommissionRenewal `json:"review"`
	SHA    string                           `json:"review_sha256"`
}

func hostReviews(p admission.DIRRenewalPlan) (map[string]hostReview, error) {
	out := map[string]hostReview{}
	for _, b := range p.Next.BirthScopes {
		id := b.Scope.PoolID
		r := p.HostReview(id, b)
		digest := r.Digest()
		if p.Reboot != nil {
			digest = r.RebootDigest()
		}
		if digest == "" {
			return nil, admission.ErrRenewal
		}
		out[id] = hostReview{r, digest}
	}
	if len(out) != 2 {
		return nil, admission.ErrRenewal
	}
	return out, nil
}

// The separately signed process graph never changes the installed role map
// or its original native installation digest. The exact B role snapshot
// and actual central command paths must match the independent review.
func (c renewalConfig) checkRecoveryRoster(g *dirroster.Graph, p admission.DIRRenewalPlan, source, identity, config, original, witness string) bool {
	if g == nil || g.Validate() != nil || g.PlanSHA256 != p.Digest() ||
		g.InstallationSHA256 != p.InstallationSHA || g.ApplierSourcePath != source ||
		g.ApplierIdentityPath != identity || g.ApplierConfigPath != config ||
		g.ApplierOriginalPlanPath != original || g.ApplierWitnessPath != witness {
		return false
	}
	b, err := securefiles.Read(config, admission.PostTerminalProofMaxBytes)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(b)) != g.ApplierConfigSHA256 {
		return false
	}
	role := "reader/" + g.PoolID
	b, err = securefiles.Read(c.Files[role].Installed, 1<<20)
	return err == nil && fmt.Sprintf("%x", sha256.Sum256(b)) == g.InventoryConfigSHA256 &&
		c.serviceScope(role, b, p, true)
}

// Static compatibility only: the old signed inventory roster is untouched.
// Exact proposed reader, applier, collector and their narrowly scoped helper
// executable/group/digest entries must already be present before first floor.
// This does not mint authority or tell us that successor certificates work.
func (c renewalConfig) staticOriginalRosterClosure(g dirroster.Graph, p admission.DIRRenewalPlan) bool {
	role := "reader/" + g.PoolID
	old, err := securefiles.Read(c.Files[role].Previous, 1<<20)
	if err != nil || !c.serviceScope(role, old, p, false) {
		return false
	}
	installed, err := securefiles.Read(c.Files[role].Installed, 1<<20)
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(installed)) != g.InventoryConfigSHA256 {
		return false
	}
	var snapshot struct {
		Services []dirroster.ProcessRole `json:"system_services"`
	}
	if json.Unmarshal(old, &snapshot) != nil {
		return false
	}
	want := []dirroster.ProcessRole{g.Reader, g.Applier, g.Collector,
		{Executable: g.Nsenter.Executable, SHA256: g.Nsenter.SHA256, Cgroup: g.Reader.Cgroup},
		{Executable: g.IP.Executable, SHA256: g.IP.SHA256, Cgroup: g.Reader.Cgroup},
		{Executable: g.NFT.Executable, SHA256: g.NFT.SHA256, Cgroup: g.Reader.Cgroup}}
	for _, t := range want {
		matches := 0
		for _, current := range snapshot.Services {
			if current == t {
				matches++
			}
		}
		if matches != 1 {
			return false
		}
	}
	return true
}
