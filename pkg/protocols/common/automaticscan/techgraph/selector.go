package techgraph

import (
	"fmt"
	"sort"
	"strings"
)

// Selector resolves detected technology signals into a concrete fire-set of
// template ids using a tech-graph artifact. It is pure and deterministic.
type Selector struct {
	g       *Graph
	byAlias map[string]string // alias/synonym/id/product -> canonical tech id
}

// NewSelector builds a selector with an alias index for fast signal resolution.
func NewSelector(g *Graph) *Selector {
	s := &Selector{g: g, byAlias: make(map[string]string)}
	// synonyms first (authoritative), then ids/products/aliases without clobbering.
	for a, id := range g.Synonyms {
		s.byAlias[normToken(a)] = id
	}
	for id, t := range g.Techs {
		if _, ok := s.byAlias[normToken(id)]; !ok {
			s.byAlias[normToken(id)] = id
		}
		if t.Product != "" {
			if _, ok := s.byAlias[normToken(t.Product)]; !ok {
				s.byAlias[normToken(t.Product)] = id
			}
		}
		for _, a := range t.Aliases {
			if _, ok := s.byAlias[normToken(a)]; !ok {
				s.byAlias[normToken(a)] = id
			}
		}
	}
	// A vendor with several products (apache, oracle, microsoft) names none of
	// them, so it resolves to its own node or stays unresolved for tag overlap.
	vendors := map[string]int{}
	for _, t := range g.Techs {
		if v := normToken(t.Vendor); v != "" && v != normToken(t.Product) {
			vendors[v]++
		}
	}
	for v, n := range vendors {
		if n < 2 {
			continue
		}
		if _, ok := g.Techs[v]; ok {
			s.byAlias[v] = v
		} else {
			delete(s.byAlias, v)
		}
	}
	return s
}

// productSignals are generic tokens that a detection still reports as a
// product or platform. Resolve looks them up and also returns them as
// unresolved, so the templates tagged with them run by tag overlap as on the
// legacy path.
var productSignals = map[string]bool{
	"memcached": true, "kubernetes": true, "k8s": true, "docker": true,
	"linux": true, "windows": true, "macos": true, "unix": true,
	"android": true, "ios": true, "aws": true, "azure": true, "gcp": true,
	"alibaba": true, "mobile": true,
}

// Resolve maps detected signal tokens (wappalyzer names, detection tags, cpe
// products) to canonical tech ids. Tokens that match no node are returned as
// unresolved so the caller can apply tag-overlap fallback.
func (s *Selector) Resolve(signals []string) (techIDs, unresolved []string) {
	seenTech := map[string]struct{}{}
	seenUnres := map[string]struct{}{}
	for _, sig := range signals {
		tok := normToken(sig)
		if tok == "" || (genericTokens[tok] && !productSignals[tok]) {
			continue
		}
		if id, ok := s.byAlias[tok]; ok {
			if _, dup := seenTech[id]; !dup {
				seenTech[id] = struct{}{}
				techIDs = append(techIDs, id)
			}
			// A node with no templates (an anchor-only technology such as
			// nginx) still falls back to tag overlap, so its templates are
			// not lost just because the artifact linked none to the node.
			if t := s.g.Techs[id]; !productSignals[tok] && t != nil && len(t.Templates) > 0 {
				continue
			}
		}
		if _, dup := seenUnres[tok]; !dup {
			seenUnres[tok] = struct{}{}
			unresolved = append(unresolved, tok)
		}
	}
	sort.Strings(techIDs)
	sort.Strings(unresolved)
	return techIDs, unresolved
}

// FireSet returns the precise template ids to execute for the given techs at the
// requested coverage tier (dependents + tier-gated baseline).
func (s *Selector) FireSet(tier Tier, techIDs []string) []string {
	ids := map[string]struct{}{}
	for _, id := range techIDs {
		if t, ok := s.g.Techs[id]; ok {
			for _, r := range t.Templates {
				ids[r.ID] = struct{}{}
			}
		}
	}
	for _, b := range s.g.Baseline {
		if tierIncludesBaseline(tier, b.Tier) {
			ids[b.ID] = struct{}{}
		}
	}
	out := make([]string, 0, len(ids))
	for id := range ids {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}

// BaselineIDs returns just the tier-gated baseline ids.
func (s *Selector) BaselineIDs(tier Tier) []string {
	var out []string
	for _, b := range s.g.Baseline {
		if tierIncludesBaseline(tier, b.Tier) {
			out = append(out, b.ID)
		}
	}
	sort.Strings(out)
	return out
}

// tierIncludesBaseline gates baseline membership by coverage tier:
//   - lean: no baseline (dependents only)
//   - balanced: balanced baseline only
//   - thorough: balanced + thorough baseline
func tierIncludesBaseline(scan, entry Tier) bool {
	switch scan {
	case TierLean:
		return false
	case TierThorough:
		return true
	default: // balanced
		return entry == TierBalanced
	}
}

// NormalizeTier coerces arbitrary input to a valid tier, defaulting to balanced.
// Case and surrounding whitespace are ignored.
func NormalizeTier(s string) Tier {
	tier, err := ParseTier(s)
	if err != nil {
		return TierBalanced
	}
	return tier
}

// ParseTier validates a coverage tier. Empty input defaults to balanced.
// Unknown values return an error instead of silently changing behavior.
func ParseTier(s string) (Tier, error) {
	switch Tier(strings.ToLower(strings.TrimSpace(s))) {
	case "", TierBalanced:
		return TierBalanced, nil
	case TierLean:
		return TierLean, nil
	case TierThorough:
		return TierThorough, nil
	default:
		return "", fmt.Errorf("invalid automatic scan coverage %q (allowed: lean, balanced, thorough)", s)
	}
}

// Candidate is a loaded template that the artifact may not know about yet.
type Candidate struct {
	ID       string
	Tags     []string
	Category string
}

// AbsentDependents returns ids of templates the graph does not contain whose
// tags resolve to exactly one of the detected techs. Ambiguous tags and
// excluded categories are left out, so this only recovers templates added
// after the artifact was generated.
func (s *Selector) AbsentDependents(detected []string, candidates []Candidate) []string {
	if s == nil || s.g == nil || len(detected) == 0 || len(candidates) == 0 {
		return nil
	}
	want := make(map[string]struct{}, len(detected))
	for _, id := range detected {
		want[id] = struct{}{}
	}
	known := s.knownIDs()
	var out []string
	for _, c := range candidates {
		if c.ID == "" {
			continue
		}
		if _, ok := known[c.ID]; ok {
			continue
		}
		// An unknown category is skipped: excluded categories such as fuzzing
		// and cloud must not be pulled in just because the path did not parse.
		if _, excluded := excludedCategories[c.Category]; excluded || c.Category == "" {
			continue
		}
		matches := map[string]struct{}{}
		for _, tag := range c.Tags {
			tok := normToken(tag)
			if len(tok) < 5 || genericTokens[tok] {
				continue
			}
			id, ok := s.byAlias[tok]
			if !ok {
				continue
			}
			matches[id] = struct{}{}
		}
		if len(matches) != 1 {
			continue
		}
		var only string
		for id := range matches {
			only = id
		}
		if _, ok := want[only]; !ok {
			continue
		}
		out = append(out, c.ID)
	}
	sort.Strings(out)
	return out
}

// knownIDs is every template id the artifact already classifies.
func (s *Selector) knownIDs() map[string]struct{} {
	ids := make(map[string]struct{})
	for _, tech := range s.g.Techs {
		for _, ref := range tech.Templates {
			ids[ref.ID] = struct{}{}
		}
	}
	for _, b := range s.g.Baseline {
		ids[b.ID] = struct{}{}
	}
	for _, d := range s.g.Detection {
		ids[d.ID] = struct{}{}
	}
	return ids
}
