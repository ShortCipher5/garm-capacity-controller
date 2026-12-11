package adminview

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"mime"
	"net/http"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// BrokerProfileRecipe is deployment-owned configuration, never browser input.
// It specifies a permitted registration shape, not allocation/native authority.
type BrokerBirthRecipe struct {
	Host   dircommission.ReaderConfig
	Policy nativeapi.Policy
	Trust  *tls.Config
}

type BrokerProfileRecipe struct {
	FirstBirth    *BrokerBirthRecipe
	ID            string
	TrustIdentity string // SHA256 of deployment-owned CA file, configuration CAS only.
	Transport     stockidentity.Configuration
	Request       admission.BrokerPoolProfileRequest
	Policies      map[int64]nativeapi.Policy
	AllowedSizes  map[string]admission.Resources
}

var recipeID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

// SetBrokerProfileRecipes must be called before serving requests. Policies are
// already immutable compiler values; all caller-owned collections are copied.
func (h *Handler) SetBrokerProfileRecipes(recipes []BrokerProfileRecipe) error {
	h.brokerProfilesMu.Lock()
	defer h.brokerProfilesMu.Unlock()
	if (!h.management && h.fleetPolicyGeneration == 0) || len(recipes) == 0 || len(recipes) > 1000 || h.brokerProfiles != nil {
		return ErrConfiguration
	}
	next := map[string]BrokerProfileRecipe{}
	pools := map[string]bool{}
	for _, r := range recipes {
		validated, err := h.validateBrokerProfileRecipe(r, next, pools)
		if err != nil {
			return err
		}
		next[r.ID] = validated
		pools[r.Request.Authority.PoolID] = true
	}
	h.brokerProfiles = next
	return nil
}

// AddFleetProfileRecipes merges newly commissioned deployment-owned recipes
// into a running active writer without replacing existing pool bindings.
func (h *Handler) AddFleetProfileRecipes(recipes []BrokerProfileRecipe) error {
	h.brokerProfilesMu.Lock()
	defer h.brokerProfilesMu.Unlock()
	if h.fleetPolicyGeneration == 0 || len(recipes) == 0 {
		return ErrConfiguration
	}
	next := maps.Clone(h.brokerProfiles)
	if next == nil {
		next = map[string]BrokerProfileRecipe{}
	}
	pools := map[string]bool{}
	for _, existing := range next {
		pools[existing.Request.Authority.PoolID] = true
	}
	added := false
	for _, r := range recipes {
		if existing, ok := next[r.ID]; ok {
			if brokerRecipeRevision(existing) != brokerRecipeRevision(r) || existing.Request.Authority.PoolID != r.Request.Authority.PoolID {
				return ErrConfiguration
			}
			continue
		}
		if pools[r.Request.Authority.PoolID] || len(next) >= 1000 {
			return ErrConfiguration
		}
		validated, err := h.validateBrokerProfileRecipe(r, next, pools)
		if err != nil {
			return err
		}
		next[r.ID] = validated
		pools[r.Request.Authority.PoolID] = true
		added = true
	}
	if added {
		h.brokerProfiles = next
	}
	return nil
}

func (h *Handler) validateBrokerProfileRecipe(r BrokerProfileRecipe, next map[string]BrokerProfileRecipe, pools map[string]bool) (BrokerProfileRecipe, error) {
	if !recipeID.MatchString(r.ID) || len(r.TrustIdentity) != 64 || next[r.ID].ID != "" || pools[r.Request.Authority.PoolID] || r.Transport.Pool != r.Request.Authority.PoolID || r.Transport.Provider != r.Request.Authority.ProviderName || r.Request.Execution.Name != "" || (len(r.Policies) == 0) != (r.FirstBirth != nil) || len(r.Policies) > 1000 || stockidentity.ValidateConfiguration(r.Transport) != nil {
		return BrokerProfileRecipe{}, ErrConfiguration
	}
	if r.FirstBirth != nil {
		b := *r.FirstBirth
		sc := b.Host.Scope
		if (!h.management && h.fleetPolicyGeneration == 0) || !sc.Valid() || b.Trust == nil || !b.Policy.GuardedDir() ||
			b.Policy.DomainID() != sc.DomainID || b.Policy.Digest() != sc.PolicyDigest || b.Policy.Host() != sc.Host || b.Policy.Controller() != sc.Controller ||
			sc.PoolID != r.Transport.Pool || sc.Controller != r.Transport.ManagedControllerID || r.Transport.ManagedServerKeyPin == "" ||
			b.Host.ServerSPKI == r.Transport.ManagedServerKeyPin || len(r.AllowedSizes) == 0 {
			return BrokerProfileRecipe{}, ErrConfiguration
		}
		b.Trust = b.Trust.Clone()
		r.FirstBirth = &b
	}
	if h.fleetPolicyGeneration > 0 && (r.Transport.ManagedServerKeyPin == "" || r.Transport.ManagedControllerID != r.Request.Authority.Controller || len(r.AllowedSizes) == 0) {
		return BrokerProfileRecipe{}, ErrConfiguration
	}
	if len(r.AllowedSizes) > 1000 {
		return BrokerProfileRecipe{}, ErrConfiguration
	}
	for name, resources := range r.AllowedSizes {
		if !(BrokerProfileSelection{Size: name, Resources: resources}).valid() {
			return BrokerProfileRecipe{}, ErrConfiguration
		}
	}
	r.AllowedSizes = maps.Clone(r.AllowedSizes)
	r.Transport.TLS = r.Transport.TLS.Clone()
	if r.Transport.TLS.RootCAs != nil {
		r.Transport.TLS.RootCAs = r.Transport.TLS.RootCAs.Clone()
	}
	r.Request.Execution.Profiles = append([]string(nil), r.Request.Execution.Profiles...)
	policies := map[int64]nativeapi.Policy{}
	for seq, p := range r.Policies {
		if seq <= 0 || p.Digest() == "" {
			return BrokerProfileRecipe{}, ErrConfiguration
		}
		policies[seq] = p
	}
	r.Policies = policies
	return r, nil
}

func (h *Handler) recipeSnapshot() map[string]BrokerProfileRecipe {
	h.brokerProfilesMu.RLock()
	defer h.brokerProfilesMu.RUnlock()
	return maps.Clone(h.brokerProfiles)
}

func (h *Handler) lookupRecipe(id string) (BrokerProfileRecipe, bool) {
	h.brokerProfilesMu.RLock()
	defer h.brokerProfilesMu.RUnlock()
	r, ok := h.brokerProfiles[id]
	return r, ok
}

// A reviewed recipe cannot silently change across an admin restart. Credentials
// are excluded; this digest is configuration CAS, never authenticated authority.
func brokerRecipeRevision(r BrokerProfileRecipe) string {
	digests := map[int64]string{}
	for sequence, p := range r.Policies {
		digests[sequence] = p.Digest()
	}
	raw, _ := json.Marshal(struct {
		ID, Endpoint, TrustIdentity              string
		ManagedServerKeyPin, ManagedControllerID string
		Request                                  admission.BrokerPoolProfileRequest
		Policies                                 map[int64]string
		AllowedSizes                             map[string]admission.Resources `json:"allowed_sizes,omitempty"`
	}{r.ID, r.Transport.Endpoint, r.TrustIdentity, r.Transport.ManagedServerKeyPin, r.Transport.ManagedControllerID, r.Request, digests, r.AllowedSizes})
	if b := r.FirstBirth; b != nil {
		extra, _ := json.Marshal([]any{b.Host.Endpoint, b.Host.ServerSPKI, b.Host.Scope, b.Policy.Digest()})
		raw = append(append(raw, 0), extra...)
	}
	hash := sha256.Sum256(raw)
	return hex.EncodeToString(hash[:])
}

type brokerProfileSummary struct {
	Pool       string              `json:"pool"`
	Repository string              `json:"repository"`
	Size       string              `json:"size_profile"`
	Sequence   int64               `json:"sequence"`
	Resources  admission.Resources `json:"resources"`
	Hosts      []string            `json:"hosts"`
}

func summarizeBrokerProfile(p admission.BrokerPoolProfile) brokerProfileSummary {
	hosts := []string{}
	for _, d := range p.Domains {
		hosts = append(hosts, d.Host)
	}
	return brokerProfileSummary{p.Pool, p.Repository, p.SizeProfile, p.Sequence, p.Resources, hosts}
}
func (h *Handler) serveBrokerProfiles(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	fail := func(code int, msg string) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
	}
	switch r.Method {
	case http.MethodGet:
		if !h.profileReadAuthenticated(r) {
			fail(401, "token rejected")
			return
		}
		profiles, err := h.store.CurrentBrokerPoolProfiles(r.Context())
		if err != nil {
			fail(503, "pool mappings unavailable")
			return
		}
		current := []brokerProfileSummary{}
		for _, p := range profiles {
			current = append(current, summarizeBrokerProfile(p))
		}
		sort.Slice(current, func(i, j int) bool { return current[i].Pool < current[j].Pool })
		birthScopes, err := h.store.PreparedDirBirthScopes(r.Context())
		if err != nil {
			fail(503, "first-birth receipts unavailable")
			return
		}
		type choice struct {
			Purpose      string                         `json:"purpose,omitempty"`
			Host         string                         `json:"host,omitempty"`
			Repository   string                         `json:"repository,omitempty"`
			Group        string                         `json:"group,omitempty"`
			Revision     string                         `json:"revision"`
			ID           string                         `json:"id"`
			Pool         string                         `json:"pool"`
			AllowedSizes map[string]admission.Resources `json:"allowed_sizes,omitempty"`
		}
		choices := []choice{}
		recipes := h.recipeSnapshot()
		for id, p := range recipes {
			c := choice{Revision: brokerRecipeRevision(p), ID: id, Pool: p.Request.Authority.PoolID}
			if b := p.FirstBirth; b != nil {
				c.Purpose = "prepare_first_birth"
				c.Host = b.Host.Scope.Host
				c.Repository = b.Host.Scope.RepositoryID
				c.Group = b.Host.Scope.GroupID
			}
			if p.FirstBirth != nil || h.fleetPolicyGeneration > 0 {
				c.AllowedSizes = p.AllowedSizes
			}
			choices = append(choices, c)
		}
		sort.Slice(choices, func(i, j int) bool { return choices[i].ID < choices[j].ID })
		_ = json.NewEncoder(w).Encode(map[string]any{"profiles": current, "birth_scopes": birthScopes, "recipes": choices, "writes_enabled": (h.management || h.fleetPolicyGeneration > 0) && len(choices) > 0, "configuration_only": true})
	case http.MethodPost:
		if !h.profileWriteAuthenticated(w, r) {
			return
		}
		if len(h.recipeSnapshot()) == 0 {
			fail(404, "registration recipes unavailable")
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			fail(415, "JSON required")
			return
		}
		raw, err := io.ReadAll(io.LimitReader(r.Body, 4097))
		if err != nil || len(raw) > 4096 {
			fail(413, "request too large")
			return
		}
		var input BrokerProfileSelection
		d := json.NewDecoder(strings.NewReader(string(raw)))
		d.DisallowUnknownFields()
		if !uniqueJSON(raw) || d.Decode(&input) != nil || d.Decode(new(any)) != io.EOF || !input.valid() {
			fail(400, "invalid registration")
			return
		}
		recipe, ok := h.lookupRecipe(input.Recipe)
		if !ok {
			fail(400, "unknown registration recipe")
			return
		}
		if input.RecipeRevision != brokerRecipeRevision(recipe) {
			fail(409, "registration recipe changed; reload and review")
			return
		}
		// Fail stale UI revisions before upstream I/O. The store checks CAS again in
		// the authoritative transaction, including concurrent writes after this read.
		current, err := h.store.CurrentBrokerPoolProfiles(r.Context())
		if err != nil {
			fail(503, "pool mappings unavailable")
			return
		}
		if current[recipe.Request.Authority.PoolID].Sequence != input.Previous {
			fail(409, "mapping changed; reload and review")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		observation, err := stockidentity.Observe(ctx, recipe.Transport)
		if err != nil {
			fail(503, "fresh stock ownership unavailable; no registration confirmed")
			return
		}
		request := recipe.Request
		request.SizeProfile = input.Size
		request.ExpectedResources = input.Resources
		request.ExpectedProfileSequence = input.Previous
		if request.SourceIdentity == "" {
			request.SourceIdentity = observation.SourceIdentity()
		}
		if b := recipe.FirstBirth; b != nil {
			if input.Previous != 0 || recipe.AllowedSizes[input.Size] != input.Resources {
				fail(409, "reviewed resource profile changed")
				return
			}
			host, err := dircommission.Observe(ctx, b.Host.Endpoint, b.Host.ServerSPKI, b.Trust, b.Host.Scope)
			if err != nil {
				fail(503, "host commissioning witness unavailable")
				return
			}
			receipt, err := h.store.PrepareDirBirthScope(ctx, host, observation, request, b.Policy, b.Host.Scope.BirthClientLeaf)
			if err != nil {
				h.audit("first-birth scope not confirmed")
				fail(409, "first-birth scope changed or unavailable")
				return
			}
			h.audit("first-birth scope prepared")
			_ = json.NewEncoder(w).Encode(map[string]any{"birth_scope": receipt, "saved": true, "configuration_only": true})
			return
		}
		profile, err := h.store.RegisterBrokerPoolProfile(ctx, request, observation, recipe.Policies)
		if errors.Is(err, admission.ErrGroupMembership) {
			fail(422, "size changes require a fresh inventory and no retained runner charges for this pool")
			return
		}
		if err != nil {
			h.audit("broker profile registration not confirmed")
			fail(409, "registration not confirmed; reload and review size, ownership and native policy")
			return
		}
		h.audit("broker profile registration recorded")
		_ = json.NewEncoder(w).Encode(map[string]any{"profile": summarizeBrokerProfile(profile), "configuration_only": true, "saved": true})
	default:
		w.Header().Set("Allow", "GET, POST")
		fail(405, "GET or POST required")
	}
}

type BrokerProfileSelection struct {
	RecipeRevision string              `json:"recipe_revision"`
	Recipe         string              `json:"recipe"`
	Size           string              `json:"size_profile"`
	Previous       int64               `json:"expected_sequence"`
	Resources      admission.Resources `json:"resources"`
}

func (input BrokerProfileSelection) valid() bool {
	return input.Resources.CPU > 0 && input.Resources.CPU%1000 == 0 && input.Resources.RAM > 0 && input.Resources.Disk > 0 && input.Resources.Runners == 1 && input.Previous >= 0 && input.Previous <= 9007199254740991 && recipeID.MatchString(input.Size)
}

// RemapActivePoolProfile is called exclusively by the enrolled operator route.
// Browser input can only select a reviewed recipe and a saved, versioned size.
func (h *Handler) RemapActivePoolProfile(ctx context.Context, env admission.Tier1WriterEnvelope, input BrokerProfileSelection) (int64, bool, error) {
	if h.fleetPolicyGeneration == 0 || h.fleetPolicyGeneration != env.Generation || !input.valid() || input.Previous == 0 {
		return 0, false, admission.ErrBrokerProfile
	}
	recipe, ok := h.lookupRecipe(input.Recipe)
	if !ok || brokerRecipeRevision(recipe) != input.RecipeRevision {
		return 0, false, admission.ErrBrokerConflict
	}
	if recipe.AllowedSizes[input.Size] != input.Resources {
		return 0, false, admission.ErrBrokerProfile
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	observed, err := stockidentity.Observe(ctx, recipe.Transport)
	if err != nil {
		return 0, false, err
	}
	request := recipe.Request
	request.SizeProfile, request.ExpectedProfileSequence, request.ExpectedResources = input.Size, input.Previous, input.Resources
	if request.SourceIdentity == "" {
		request.SourceIdentity = observed.SourceIdentity()
	}
	env.RequestDigest = input.RecipeRevision
	return h.store.RemapActivePoolProfile(ctx, env, request, observed, recipe.Policies)
}

// ValidateBrokerProfileRecipes performs the same startup validation without
// opening a ledger, making upstream requests or enabling an HTTP surface.
func ValidateBrokerProfileRecipes(recipes []BrokerProfileRecipe) error {
	return (&Handler{management: true}).SetBrokerProfileRecipes(recipes)
}
