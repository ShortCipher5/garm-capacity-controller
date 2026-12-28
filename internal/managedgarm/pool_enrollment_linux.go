package managedgarm

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
)

// PoolEnrollment maps slots A and B explicitly. Repository enrollment order
// follows numeric IDs and need not coincide with the desired slot order.
type PoolEnrollment struct {
	Enrollment RepositoryEnrollment
	Pools      []ReviewedPool
}
type ReviewedPool struct {
	RepositoryID                int64
	ProviderName, Image, Flavor string
	TemplateID                  uint64
}

type pilotPoolSpec struct {
	ProviderName string   `json:"provider_name"`
	Image        string   `json:"image"`
	Flavor       string   `json:"flavor"`
	TemplateID   uint64   `json:"template_id"`
	MaxRunners   uint64   `json:"max_runners"`
	Arch         string   `json:"os_arch"`
	Tags         []string `json:"tags"`
}

func pilotSetting(s string) bool {
	return len(s) > 0 && len(s) <= 256 && strings.TrimSpace(s) == s && strings.IndexFunc(s, func(r rune) bool { return r < 32 || r == 127 }) < 0
}

func (p ReviewedPool) spec(i int) pilotPoolSpec {
	tag := [2]string{"garm-qual-pair-a", "garm-qual-pair-b"}[i]
	return pilotPoolSpec{
		ProviderName: p.ProviderName, Image: p.Image, Flavor: p.Flavor,
		TemplateID: p.TemplateID, Arch: "amd64", MaxRunners: 1, Tags: []string{tag},
	}
}

type poolBinding struct {
	PlanSHA256   string
	Repositories [2]string
}
type poolPair struct {
	Binding poolBinding
	IDs     [2]string
}

func (p PoolEnrollment) bind(f *bootstrapFiles) (poolBinding, error) {
	e := p.Enrollment
	if !e.valid() || !e.Boundary.GuardedDirStagedGateway || len(p.Pools) != 2 || p.Pools[0].ProviderName == p.Pools[1].ProviderName || p.Pools[0].RepositoryID == p.Pools[1].RepositoryID || verifyCredentialReceipt(f, e) != nil {
		return poolBinding{}, ErrBoundary
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return poolBinding{}, ErrBoundary
	}
	b := poolBinding{PlanSHA256: hashBytes(raw)}
	for i, pool := range p.Pools {
		if !pilotSetting(pool.Image) || !pilotSetting(pool.Flavor) || pool.TemplateID >= 1<<53 || !providerName.MatchString(pool.ProviderName) || pool.TemplateID == 0 {
			return poolBinding{}, ErrBoundary
		}
		for _, r := range e.Repositories {
			if r.ID == pool.RepositoryID {
				rec, err := enrollmentReceiptRead(f, e, r)
				if err != nil {
					return poolBinding{}, ErrBoundary
				}
				b.Repositories[i] = rec.UUID
			}
		}
		if b.Repositories[i] == "" {
			return poolBinding{}, ErrBoundary
		}
	}
	if b.Repositories[0] == b.Repositories[1] {
		return poolBinding{}, ErrBoundary
	}
	return b, nil
}

func matchesReviewedPool(raw []byte, s pilotPoolSpec, repo, id string, enabled bool) bool {
	f, err := keyedJSONObject(raw, true)
	// Stock v0.2.2 omits false enabled and zero idle on readback.
	if idle, ok := f["min_idle_runners"]; ok && string(idle) != "0" {
		return false
	}
	if value, ok := f["enabled"]; (enabled || ok) && string(value) != strconv.FormatBool(enabled) {
		return false
	}
	if err != nil || !stockUUID(id) || !enrollmentText(f, "id", id) || !enrollmentText(f, "repo_id", repo) ||
		!enrollmentText(f, "provider_name", s.ProviderName) || !enrollmentText(f, "image", s.Image) || !enrollmentText(f, "flavor", s.Flavor) ||
		!enrollmentText(f, "os_type", "linux") || !enrollmentText(f, "os_arch", s.Arch) ||
		!enrollmentNumber(f, "template_id", s.TemplateID) || !enrollmentNumber(f, "max_runners", 1) ||
		string(f["enable_shell"]) != "false" {
		return false
	}
	for key := range f {
		if key != strings.ToLower(key) {
			return false
		}
	}
	if f["proxy_id"] != nil {
		return false
	}
	for _, key := range []string{"forge_instance_id", "org_id", "enterprise_id", "github-runner-group"} {
		if v, ok := f[key]; ok && string(v) != `""` {
			return false
		}
	}
	if v, ok := f["instances"]; ok {
		rows, err := enrollmentArray(v)
		if err != nil || len(rows) != 0 {
			return false
		}
	}
	if v, ok := f["extra_specs"]; ok {
		fields, err := keyedJSONObject(v, true)
		if err != nil || len(fields) != 0 {
			return false
		}
	}
	tags, err := enrollmentArray(f["tags"])
	if err != nil || len(tags) != 1 {
		return false
	}
	tag, err := keyedJSONObject(tags[0], true)
	return err == nil && enrollmentText(tag, "name", s.Tags[0])
}

// Verify both explicit native template selections before consuming the single
// disabled-pair attempt. Stock GARM v0.2.2 rejects an unknown template or one
// whose OS/forge differs from the repository pool. Its authenticated template
// GET returns the ID, os_type, forge_type, and base64-encoded template data.
func (p PoolEnrollment) preflightTemplates(ctx context.Context, x enrollmentExchange) error {
	for _, pool := range p.Pools {
		raw, err := x(ctx, http.MethodGet, "/api/v1/templates/"+strconv.FormatUint(pool.TemplateID, 10), nil, false)
		fields, de := keyedJSONObject(raw, true)
		var data []byte
		if err != nil || de != nil || !enrollmentNumber(fields, "id", pool.TemplateID) ||
			!enrollmentText(fields, "os_type", "linux") || !enrollmentText(fields, "forge_type", "github") ||
			json.Unmarshal(fields["data"], &data) != nil || len(data) == 0 {
			return ErrBoundary
		}
	}
	return nil
}

// Recheck the entire expected prefix, including the other repository, after
// each write. A list row can never substitute for an original acknowledgement.
func (p PoolEnrollment) inventory(ctx context.Context, x enrollmentExchange, pair poolPair, enabled int) error {
	e := p.Enrollment
	if enrollmentStockController(ctx, e, x) != nil || verifyCredentialInventory(ctx, e, false, x) != nil {
		return ErrBoundary
	}
	raw, err := x(ctx, http.MethodGet, "/api/v1/providers", nil, true)
	if err != nil || initialProviderListMatches(raw, []string{p.Pools[0].ProviderName, p.Pools[1].ProviderName}) != nil {
		return ErrBoundary
	}
	list := func(path string) ([]json.RawMessage, error) {
		raw, err := x(ctx, http.MethodGet, "/api/v1/"+path, nil, true)
		if err != nil {
			return nil, ErrBoundary
		}
		return enrollmentArray(raw)
	}
	repos, err := list("repositories")
	if err != nil || len(repos) != 2 {
		return ErrBoundary
	}
	pools, err := list("pools")
	if err != nil {
		return ErrBoundary
	}
	empty := func(path string) bool { rows, err := list(path); return err == nil && len(rows) == 0 }
	count := 0
	for i, pool := range p.Pools {
		repo, id := pair.Binding.Repositories[i], pair.IDs[i]
		base := "repositories/" + repo
		r := e.Repositories[0]
		if r.ID != pool.RepositoryID {
			r = e.Repositories[1]
		}
		if !enrollmentRepositoryMatches(repos[0], e, r, repo, id) && !enrollmentRepositoryMatches(repos[1], e, r, repo, id) {
			return ErrBoundary
		}
		raw, err := x(ctx, http.MethodGet, "/api/v1/"+base, nil, false)
		if err != nil || !enrollmentRepositoryMatches(raw, e, r, repo, id) || !empty(base+"/instances") || !empty(base+"/scalesets") {
			return ErrBoundary
		}
		rows, err := list(base + "/pools")
		if err != nil {
			return ErrBoundary
		}
		if id == "" {
			if len(rows) != 0 {
				return ErrBoundary
			}
			continue
		}
		count++
		matches := func(row []byte) bool { return matchesReviewedPool(row, pool.spec(i), repo, id, i < enabled) }
		if len(rows) != 1 || !matches(rows[0]) {
			return ErrBoundary
		}
		found := false
		for _, row := range pools {
			if matches(row) {
				found = true
			}
		}
		raw, err = x(ctx, http.MethodGet, "/api/v1/pools/"+id, nil, false)
		if !found || err != nil || !matches(raw) {
			return ErrBoundary
		}
	}
	if count != len(pools) || !empty("scalesets") || !empty("instances") {
		return ErrBoundary
	}
	return nil
}

func (p PoolEnrollment) run(ctx context.Context, f *bootstrapFiles, x enrollmentExchange, proof enrollmentProof, enable bool) ([2]string, error) {
	var none [2]string
	b, err := p.bind(f)
	if err != nil || ctx.Err() != nil {
		return none, ErrBoundary
	}
	pair := poolPair{Binding: b}
	phase := "native-pools-disabled"
	if enable {
		pair, err = disabledPair(f, b)
		if err != nil {
			return none, err
		}
		phase = "native-pools-enable"
	}
	enabled := 0
	check := func() bool {
		current, err := p.bind(f)
		return err == nil && current == b && ctx.Err() == nil && proof(ctx, p.Enrollment) == nil && p.inventory(ctx, x, pair, enabled) == nil && ctx.Err() == nil
	}
	// A single exclusive, synced attempt covers both operations. Partial
	// success requires operator reconciliation, never a retry or automatic undo.
	if !check() || (!enable && p.preflightTemplates(ctx, x) != nil) || ctx.Err() != nil || f.create(phase+"-attempt.json", pair) != nil {
		return none, ErrBoundary
	}
	for i, pool := range p.Pools {
		repo := b.Repositories[i]
		method, path := http.MethodPost, "/api/v1/repositories/"+repo+"/pools"
		var body any = struct {
			pilotPoolSpec
			Enabled bool     `json:"enabled"`
			MinIdle uint64   `json:"min_idle_runners"`
			OS      string   `json:"os_type"`
			Shell   bool     `json:"enable_shell"`
			Extra   struct{} `json:"extra_specs"`
		}{pilotPoolSpec: pool.spec(i), OS: "linux"}
		if enable {
			method, path = http.MethodPut, "/api/v1/pools/"+pair.IDs[i]
			body = map[string]bool{"enabled": true}
		}
		raw, err := x(ctx, method, path, body, false)
		fields, de := keyedJSONObject(raw, true)
		var id string
		if err != nil || de != nil || json.Unmarshal(fields["id"], &id) != nil || !stockUUID(id) || f.create(phase+"-"+strconv.Itoa(i)+"-ack.json", id) != nil {
			return none, ErrBoundary
		}
		if enable && id != pair.IDs[i] || i == 1 && id == pair.IDs[0] || !matchesReviewedPool(raw, pool.spec(i), repo, id, enable) {
			return none, ErrBoundary
		}
		pair.IDs[i] = id
		if enable {
			enabled++
		}
		if !check() {
			return none, ErrBoundary
		}
	}
	if f.create(phase+"-complete.json", pair) != nil {
		return none, ErrBoundary
	}
	return pair.IDs, nil
}

func (p PoolEnrollment) execute(ctx context.Context, enable bool) (ids [2]string, err error) {
	if !p.Enrollment.valid() || !p.Enrollment.Boundary.GuardedDirStagedGateway {
		return ids, ErrBoundary
	}
	err = withEnrollmentSession(ctx, p.Enrollment, func(ctx context.Context, f *bootstrapFiles, x enrollmentExchange) error {
		var e error
		ids, e = p.run(ctx, f, x, verifyEnrollmentApp, enable)
		return e
	})
	return
}

func EnrollReviewedDisabledPools(ctx context.Context, p PoolEnrollment) ([2]string, error) {
	return p.execute(ctx, false)
}
func EnableReviewedPools(ctx context.Context, p PoolEnrollment) ([2]string, error) {
	return p.execute(ctx, true)
}

func disabledPair(f *bootstrapFiles, b poolBinding) (poolPair, error) {
	phase := "native-pools-disabled"
	var pair, attempt poolPair
	if f.read(phase+"-attempt.json", &attempt) != nil || attempt != (poolPair{Binding: b}) || f.read(phase+"-complete.json", &pair) != nil || pair.Binding != b || pair.IDs[0] == pair.IDs[1] {
		return poolPair{}, ErrBoundary
	}
	for i, id := range pair.IDs {
		var ack string
		if !stockUUID(id) || f.read(phase+"-"+strconv.Itoa(i)+"-ack.json", &ack) != nil || ack != id {
			return poolPair{}, ErrBoundary
		}
	}
	return pair, nil
}
