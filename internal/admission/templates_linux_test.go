package admission

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/pressurepolicy"
)

func TestResourceTemplates(t *testing.T) {
	ctx := t.Context()
	s := sqliteFixtureStore(t, fixture(time.Now()), true)
	rule := func(limit int64) *FairUse {
		return &FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 15, Limit: limit}}}
	}
	snap := func() Config { return sqliteSnapshot(t, s).Config }
	edit := func(action, id, parent string, p *FairUse, want error) PolicyChange {
		t.Helper()
		ch := PolicyChange{Action: action, Revision: PolicyRevision(snap()), Target: id, Parent: parent, FairUse: p, Reason: "review inheritance"}
		if err := s.ApplyAdminPolicyChange(ctx, ch, false); !errors.Is(err, want) {
			t.Fatalf("%s %s got %v want %v", action, id, err, want)
		}
		return ch
	}
	edit("fair_use_template", "a", "fleet", rule(7000), nil)
	if snap().Hosts["b"].FairUse != nil {
		t.Fatal("implicit assignment")
	}
	edit("host_fair_use_parent", "a", "fleet", nil, nil)
	edit("host_fair_use_parent", "b", "fleet", nil, nil)
	before := PolicyRevision(snap())
	edit("host_fair_use", "b", "", rule(7000), nil)
	if before == PolicyRevision(snap()) {
		t.Fatal("same-value override must invalidate review")
	}
	ch := edit("fair_use_template", "a", "fleet", rule(5000), nil)
	if err := s.ApplyAdminPolicyChange(ctx, ch, false); !errors.Is(err, ErrPolicyConflict) {
		t.Fatal(err)
	}
	c := snap()
	if c.Hosts["a"].FairUse.Windows[0].Limit != 5000 || c.Hosts["b"].FairUse.Windows[0].Limit != 7000 || !c.Hosts["b"].FairUseOverride {
		t.Fatal("incorrect inheritance")
	}
	var audit string
	if err := s.db.QueryRow("SELECT request_key FROM audit WHERE kind='admin_policy_change' ORDER BY rowid DESC LIMIT 1").Scan(&audit); err != nil || !strings.Contains(audit, `"affected":["a"]`) {
		t.Fatal(err, audit)
	}
	c.Hosts["a"].FairUse.Windows[0].Limit = 6000
	if validateConfig(c) == nil {
		t.Fatal("accepted inconsistent effective policy")
	}
	edit("fair_use_template", "a", "fleet", nil, ErrDenied)
	edit("host_fair_use_parent", "a", "unknown", nil, ErrDenied)
	edit("host_fair_use", "b", "", nil, nil)
	edit("fair_use_template", "a", "fleet", rule(4000), nil)
	if snap().Hosts["b"].FairUse != nil {
		t.Fatal("disabled override lost")
	}
	edit("host_fair_use_parent", "b", "fleet", nil, nil)
	edit("fair_use_template", "a", "builders", rule(2500), nil)
	edit("host_fair_use_parent", "a", "builders", nil, nil)
	edit("host_fair_use_parent", "b", "", nil, nil)
	edit("fair_use_template", "a", "fleet", nil, nil)
	c = snap()
	if c.Hosts["a"].FairUse.Windows[0].Limit != 2500 || c.Hosts["b"].FairUse.Windows[0].Limit != 4000 || c.Hosts["b"].FairUseParent != "" {
		t.Fatal("class or unlink")
	}
}

func TestResourceTemplateScope(t *testing.T) {
	c := fixture(time.Now())
	p := FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 15, Limit: 5000}}}
	c.FairUseTemplates = map[string]FairUse{"fleet": p}
	for id, h := range c.Hosts {
		h.FairUseParent = "fleet"
		h.FairUse = &p
		c.Hosts[id] = h
	}
	spec := Tier1ActivationSpec{Scopes: []Tier1ScopePin{{Host: "a", PoolID: "app"}}}
	ch := PolicyChange{Action: "fair_use_template", Parent: "fleet", Target: "a", FairUse: &FairUse{Windows: []pressurepolicy.CPUWindow{{Minutes: 15, Limit: 8000}}}}
	if _, err := editFairUse(&c, ch, &spec); !errors.Is(err, ErrDenied) {
		t.Fatalf("unscoped host got %v", err)
	}
	h := c.Hosts["b"]
	h.FairUseOverride = true
	c.Hosts["b"] = h
	if _, err := editFairUse(&c, ch, &spec); err != nil || c.Hosts["b"].FairUse.Windows[0].Limit != 5000 {
		t.Fatalf("override lost %v", err)
	}
}
