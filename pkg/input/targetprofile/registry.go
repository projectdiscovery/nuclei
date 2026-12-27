package targetprofile

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/index"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
)

// Registry maps targets to their template selection.
//
// Targets are bound while inputs are read, then Prepare is called with the
// loaded templates before the scan starts. Selections are interned, so targets
// sharing a selector share one memoized decision per template.
type Registry struct {
	templatesDir string

	mu           sync.RWMutex
	targets      map[targetKey]*Selection
	selections   map[string]*Selection
	rules        map[string]*rule
	profiles     map[string]selector
	unrestricted bool

	metadata map[string]*index.Metadata
}

var _ protocols.TargetScope = (*Registry)(nil)

// NewRegistry creates a registry resolving profiles and relative template
// paths against templatesDir.
func NewRegistry(templatesDir string) *Registry {
	return &Registry{
		templatesDir: templatesDir,
		targets:      make(map[targetKey]*Selection),
		selections:   make(map[string]*Selection),
		rules:        make(map[string]*rule),
		profiles:     make(map[string]selector),
	}
}

// Line is a parsed target line.
type Line struct {
	Target string
	// IP is the address the target is pinned to, empty when it is not.
	IP string
	// Selection is nil when the line selects every template.
	Selection *Selection
}

// targetKey identifies a stored input: the same target pinned to different
// ips is scanned, and selected, separately.
type targetKey struct {
	input string
	ip    string
}

func keyOf(input *contextargs.MetaInput) targetKey {
	return targetKey{input: input.Input, ip: input.CustomIP}
}

// ParseLine parses a target line into its target, ip and selection.
func (r *Registry) ParseLine(line string) (Line, error) {
	target, profile, ip, sel, err := parseLine(line)
	if err != nil {
		return Line{}, err
	}
	if profile == "" && len(sel) == 0 {
		// nothing narrows the templates, e.g. a line that only sets an ip
		return Line{Target: target, IP: ip}, nil
	}
	if profile != "" {
		base, err := r.profile(profile)
		if err != nil {
			return Line{}, fmt.Errorf("target %q: %w", target, err)
		}
		sel = base.merge(sel)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	compiled, err := r.internRule(sel)
	if err != nil {
		return Line{}, fmt.Errorf("target %q: %w", target, err)
	}
	return Line{Target: target, IP: ip, Selection: r.internSelection([]*rule{compiled})}, nil
}

// Bind records the selection of a newly stored input; nil means unrestricted.
func (r *Registry) Bind(input *contextargs.MetaInput, selection *Selection) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := keyOf(input)
	if selection == nil {
		r.unrestricted = true
		if _, ok := r.targets[key]; ok {
			r.targets[key] = nil
		}
		return
	}
	current, ok := r.targets[key]
	switch {
	case !ok:
		r.targets[key] = selection
	case current != nil:
		r.targets[key] = r.union(current, selection)
	}
}

// Merge records the selection of an input that was already stored, so a
// target listed more than once runs the union of its selections and is
// scanned once.
func (r *Registry) Merge(input *contextargs.MetaInput, selection *Selection) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := keyOf(input)
	current, ok := r.targets[key]
	switch {
	case !ok || current == nil:
		// already unrestricted
	case selection == nil:
		r.unrestricted = true
		r.targets[key] = nil
	default:
		r.targets[key] = r.union(current, selection)
	}
}

// BindTech narrows input to the templates tech selects, as a `tech` target
// line would, and records the versions detected for some of that tech. An
// input bound by a target line keeps its selection, also when a plain
// duplicate widened it to every template: a union with tech would widen a
// selection, replacing it would drop what the line asked for.
func (r *Registry) BindTech(input *contextargs.MetaInput, tech []string, versions map[string][]string) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := keyOf(input)
	if _, bound := r.targets[key]; bound {
		return nil
	}
	sel := selector{keyTech: tech}
	for name, detected := range versions {
		for _, version := range detected {
			sel[keyTechVersion] = append(sel[keyTechVersion], name+techVersionSeparator+version)
		}
	}
	compiled, err := r.internRule(sel)
	if err != nil {
		return err
	}
	r.targets[key] = r.internSelection([]*rule{compiled})
	return nil
}

// Scoped reports whether any target has a selection.
func (r *Registry) Scoped() bool {
	r.mu.RLock()
	defer r.mu.RUnlock()

	return len(r.selections) > 0
}

// LoadFilter returns the templates worth loading: those selected for at least
// one target. It returns nil when some target is unrestricted, since that
// target needs every template.
func (r *Registry) LoadFilter() index.FilterFunc {
	r.mu.RLock()
	defer r.mu.RUnlock()

	if r.unrestricted || len(r.rules) == 0 {
		return nil
	}
	rules := make([]*rule, 0, len(r.rules))
	for _, compiled := range r.rules {
		rules = append(rules, compiled)
	}
	return func(m *index.Metadata) bool { return anyMatches(rules, m) }
}

// Prepare indexes the metadata of the templates about to run.
func (r *Registry) Prepare(tpls []*templates.Template) {
	metadata := make(map[string]*index.Metadata, len(tpls))
	for _, tpl := range tpls {
		metadata[tpl.Path] = index.NewMetadataFromTemplate(tpl.Path, tpl)
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	r.metadata = metadata
	for _, selection := range r.selections {
		selection.decisions.Clear()
	}
}

// For returns the selection of input, or nil when every template applies.
func (r *Registry) For(input *contextargs.MetaInput) protocols.TemplateSelection {
	r.mu.RLock()
	selection := r.targets[keyOf(input)]
	r.mu.RUnlock()

	// a nil *Selection must not become a non-nil interface
	if selection == nil {
		return nil
	}
	return selection
}

func (r *Registry) profile(name string) (selector, error) {
	r.mu.RLock()
	sel, ok := r.profiles[name]
	r.mu.RUnlock()
	if ok {
		return sel, nil
	}

	sel, ignored, err := loadProfile(name, r.templatesDir)
	if err != nil {
		return nil, err
	}
	if len(ignored) > 0 {
		gologger.Warning().Msgf("Profile %q keys %s apply to the whole scan and are ignored per target", name, strings.Join(ignored, ", "))
	}

	r.mu.Lock()
	r.profiles[name] = sel
	r.mu.Unlock()
	return sel, nil
}

func (r *Registry) internRule(sel selector) (*rule, error) {
	key, err := canonicalKey(sel)
	if err != nil {
		return nil, err
	}
	if compiled, ok := r.rules[key]; ok {
		return compiled, nil
	}
	compiled, err := compileRule(sel, r.templatesDir)
	if err != nil {
		return nil, err
	}
	r.rules[key] = compiled
	return compiled, nil
}

func (r *Registry) internSelection(rules []*rule) *Selection {
	keys := make([]string, len(rules))
	for i, compiled := range rules {
		keys[i] = compiled.key
	}
	key := strings.Join(keys, "\n")
	if selection, ok := r.selections[key]; ok {
		return selection
	}
	selection := &Selection{registry: r, rules: rules, decisions: new(sync.Map)}
	r.selections[key] = selection
	return selection
}

func (r *Registry) union(a, b *Selection) *Selection {
	if a == b {
		return a
	}
	rules := slices.Concat(a.rules, b.rules)
	slices.SortFunc(rules, func(x, y *rule) int { return strings.Compare(x.key, y.key) })
	rules = slices.CompactFunc(rules, func(x, y *rule) bool { return x.key == y.key })
	return r.internSelection(rules)
}

// Selection is the template selection of one or more targets: a template is
// selected when any of its rules selects it.
type Selection struct {
	registry *Registry
	rules    []*rule
	// decisions caches Allows per template path. Selections may share one map,
	// so it never holds a decision that depends on a detected version.
	decisions *sync.Map
}

var _ protocols.TemplateSelection = (*Selection)(nil)

// SkipsForVersion reports whether the template loaded from templatePath is
// left out only because the detected version of its product is outside its
// affected-versions.
func (s *Selection) SkipsForVersion(templatePath string) bool {
	s.registry.mu.RLock()
	m := s.registry.metadata[templatePath]
	s.registry.mu.RUnlock()

	return m != nil && !s.Allows(templatePath) && slices.ContainsFunc(s.rules, func(r *rule) bool { return r.outsideAffectedVersions(m) })
}

// Key identifies the selection: the canonical keys of its rules, sorted. Targets
// that select the same templates share a key, and a profile that now selects
// another set for a target changes it.
func (s *Selection) Key() string {
	if s == nil {
		return ""
	}
	keys := make([]string, len(s.rules))
	for i, compiled := range s.rules {
		keys[i] = compiled.key
	}
	slices.Sort(keys)
	return strings.Join(keys, "\x00")
}

// Allows reports whether the template loaded from templatePath is selected.
// Templates unknown to Prepare are allowed rather than silently dropped.
func (s *Selection) Allows(templatePath string) bool {
	s.registry.mu.RLock()
	m := s.registry.metadata[templatePath]
	s.registry.mu.RUnlock()

	// a detected version decides this one, so the cache cannot hold it
	if m != nil && len(m.AffectedVersions) > 0 && slices.ContainsFunc(s.rules, func(r *rule) bool { return len(r.versions) > 0 }) {
		return anyMatches(s.rules, m)
	}

	if allowed, ok := s.decisions.Load(templatePath); ok {
		return allowed.(bool)
	}

	allowed := m == nil || anyMatches(s.rules, m)
	s.decisions.Store(templatePath, allowed)
	return allowed
}
