package admission

import (
	"reflect"
	"regexp"
	"sort"
)

var templateName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

// The reserved name "fleet" identifies the shared default. Membership is
// explicit even for that default. Commissioning never implicitly opts in.
func validTemplates(c Config) bool {
	if len(c.FairUseTemplates) > 128 {
		return false
	}
	for name, p := range c.FairUseTemplates {
		if !templateName.MatchString(name) || !p.Valid() {
			return false
		}
	}
	for _, h := range c.Hosts {
		if h.FairUseParent == "" {
			if h.FairUseOverride {
				return false
			}
			continue
		}
		p, ok := c.FairUseTemplates[h.FairUseParent]
		if !ok || !h.FairUseOverride && !reflect.DeepEqual(h.FairUse, &p) {
			return false
		}
	}
	return true
}

type policySource struct {
	Policy   *FairUse `json:"fair_use,omitempty"`
	Parent   string   `json:"parent,omitempty"`
	Override bool     `json:"override,omitempty"`
	Affected []string `json:"affected,omitempty"`
}

func editFairUse(c *Config, ch PolicyChange, activeWriter *Tier1ActivationSpec) (any, error) {
	h, ok := c.Hosts[ch.Target]
	if !ok || ch.Budget != nil || ch.CPUCapMillis != nil || ch.Metadata != nil || ch.Mode != "" || ch.FairUse != nil && !ch.FairUse.Valid() {
		return nil, ErrDenied
	}
	old := policySource{Policy: h.FairUse, Parent: h.FairUseParent, Override: h.FairUseOverride}
	switch ch.Action {
	case "host_fair_use":
		h.FairUse = ch.FairUse
		h.FairUseOverride = h.FairUseParent != ""
	case "host_fair_use_parent":
		// Unlinking freezes the effective value as an independent copy.
		if ch.Parent != "" {
			p, exists := c.FairUseTemplates[ch.Parent]
			if !exists {
				return nil, ErrDenied
			}
			h.FairUse = &p
		}
		h.FairUseParent = ch.Parent
		h.FairUseOverride = false
	case "fair_use_template":
		if !templateName.MatchString(ch.Parent) {
			return nil, ErrDenied
		}
		old = policySource{Parent: ch.Parent}
		if p, exists := c.FairUseTemplates[ch.Parent]; exists {
			old.Policy = &p
		}
		for id, host := range c.Hosts {
			if host.FairUseParent != ch.Parent {
				continue
			}
			if ch.FairUse == nil {
				return nil, ErrDenied
			}
			if host.FairUseOverride {
				continue
			}
			if activeWriter != nil && !activeWriter.canEditHost(id) {
				return nil, ErrDenied
			}
			host.FairUse = ch.FairUse
			c.Hosts[id] = host
			old.Affected = append(old.Affected, id)
		}
		sort.Strings(old.Affected)
		if ch.FairUse == nil {
			if old.Policy == nil {
				return nil, ErrDenied
			}
			delete(c.FairUseTemplates, ch.Parent)
		} else {
			if c.FairUseTemplates == nil {
				c.FairUseTemplates = make(map[string]FairUse)
			}
			c.FairUseTemplates[ch.Parent] = *ch.FairUse
		}
		return old, nil
	default:
		return nil, ErrDenied
	}
	c.Hosts[ch.Target] = h
	return old, nil
}
