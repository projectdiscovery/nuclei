package index

import (
	"path/filepath"
	"slices"
	"strings"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates/types"
)

// Filter represents filtering criteria for template metadata.
//
// Inclusion fields (e.g., Authors, Tags, IDs, Severities, ProtocolTypes) use
// AND logic across different filter types and OR logic within each type.
// Exclusion fields (e.g., ExcludeTags, ExcludeIDs, ExcludeSeverities,
// ExcludeProtocolTypes) take precedence over normal inclusion fields.
// IncludeTags can force inclusion only for the same excluded tag; other
// exclusion criteria and unrelated excluded tags still apply. IncludeTemplates
// remains an explicit template override.
type Filter struct {
	// once ensures that IDs and ExcludedIDs are compiled the first time Matches is called.
	once sync.Once

	// Authors to include.
	Authors []string

	// Tags to include.
	Tags []string

	// ExcludeTags to exclude (takes precedence over Tags).
	ExcludeTags []string

	// IncludeTags to force include matching tag exclusions.
	IncludeTags []string

	// IDs to include (supports wildcards).
	IDs []string

	// includeIDs is a map of IDs for a quick lookup.
	includeIDs map[string]struct{}

	// includeIDPatterns are the patterns extracted from IDs.
	includeIDPatterns []string

	// ExcludeIDs to exclude (supports wildcards).
	ExcludeIDs []string

	// excludeIDs is a map of ExcludeIDs for a quick lookup.
	excludeIDs map[string]struct{}

	// excludeIDPatterns are the patterns extracted from ExcludeIDs.
	excludeIDPatterns []string

	// IncludeTemplates paths to force include even if excluded.
	IncludeTemplates []string

	// ExcludeTemplates paths to exclude.
	ExcludeTemplates []string

	// Severities to include.
	Severities []severity.Severity

	// ExcludeSeverities to exclude.
	ExcludeSeverities []severity.Severity

	// ProtocolTypes to include.
	ProtocolTypes []types.ProtocolType

	// ExcludeProtocolTypes to exclude.
	ExcludeProtocolTypes []types.ProtocolType
}

// Matches checks if metadata matches the filter criteria.
func (f *Filter) Matches(m *Metadata) bool {
	f.once.Do(f.Compile)

	if f.matchesIncludeTemplate(m) {
		return true
	}

	if f.isExcluded(m) {
		return false
	}

	if !f.matchesIncludes(m) {
		return false
	}

	return true
}

// matchesIncludeTemplate checks if template is explicitly included by path.
func (f *Filter) matchesIncludeTemplate(m *Metadata) bool {
	if len(f.IncludeTemplates) > 0 {
		for _, includePath := range f.IncludeTemplates {
			if matchesPath(m.FilePath, includePath) {
				return true
			}
		}
	}

	return false
}

// isExcluded checks if template should be excluded.
func (f *Filter) isExcluded(m *Metadata) bool {
	if len(f.ExcludeTemplates) > 0 {
		for _, excludePath := range f.ExcludeTemplates {
			if matchesPath(m.FilePath, excludePath) {
				return true
			}
		}
	}

	if len(f.ExcludeTags) > 0 {
		for _, excludeTag := range f.ExcludeTags {
			if m.HasTag(excludeTag) && !slices.Contains(f.IncludeTags, excludeTag) {
				return true
			}
		}
	}

	if len(f.ExcludeIDs) > 0 {
		if f.matchesExcludeID(m.ID) {
			return true
		}
	}

	if len(f.ExcludeSeverities) > 0 {
		if slices.ContainsFunc(f.ExcludeSeverities, m.MatchesSeverity) {
			return true
		}
	}

	if len(f.ExcludeProtocolTypes) > 0 {
		if slices.ContainsFunc(f.ExcludeProtocolTypes, m.MatchesProtocol) {
			return true
		}
	}

	return false
}

// matchesIncludes checks if metadata matches include filters.
//
// Returns true if no include filters are specified, or if all specified filter
// types match.
func (f *Filter) matchesIncludes(m *Metadata) bool {
	if len(f.Authors) > 0 {
		if !slices.ContainsFunc(f.Authors, m.HasAuthor) {
			return false
		}
	}

	if len(f.Tags) > 0 {
		if !slices.ContainsFunc(f.Tags, m.HasTag) {
			return false
		}
	}

	if len(f.IDs) > 0 {
		if !f.matchesIncludeID(m.ID) {
			return false
		}
	}

	// A template that declares no severity, or a protocol type that does not
	// map, passes an inclusion filter, as the parse-time filter has always
	// allowed (pkg/templates/tag_filter.go isSeverityMatch and
	// isTemplateTypeMatch). The index is an optimisation in front of the same
	// decision, so it must not drop what the scan would have run: dropping it
	// here would change the result of -severity or -type for templates the
	// index happens to see first. Exclusions stay strict, so such a template is
	// never excluded by a severity or type it does not have.
	if len(f.Severities) > 0 {
		if m.Severity != severity.Undefined.String() && !slices.ContainsFunc(f.Severities, m.MatchesSeverity) {
			return false
		}
	}

	if len(f.ProtocolTypes) > 0 {
		if m.ProtocolType != types.InvalidProtocol.String() && !slices.ContainsFunc(f.ProtocolTypes, m.MatchesProtocol) {
			return false
		}
	}

	return true
}

// Compile pre-processes IDs and ExcludeIDs into fast lookup structures.
// The first time Matches is called, this is called automatically.
// If IDs, ExcludeIDs, Tags, Authors, ExcludeTags or IncludeTags are modified
// after calling Matches, this must be called manually.
// This method is not thread-safe, so make sure noone is using the filter when calling it.
func (f *Filter) Compile() {
	// Template tags and authors are trimmed and lowercased at parse time
	// (stringslice.Normalize). CLI flags arrive normalized from goflags, but
	// SDK filters (lib.WithTemplateFilters) and .nuclei-ignore tags do not,
	// so normalize them here as the legacy templates.TagFilter did.
	f.Tags = normalizeFilterValues(f.Tags)
	f.Authors = normalizeFilterValues(f.Authors)
	f.ExcludeTags = normalizeFilterValues(f.ExcludeTags)
	f.IncludeTags = normalizeFilterValues(f.IncludeTags)

	f.includeIDPatterns = nil
	f.includeIDs = make(map[string]struct{}, len(f.IDs))
	for _, p := range f.IDs {
		idOrPattern := strings.ToLower(p)
		if strings.ContainsAny(idOrPattern, "*?[") {
			f.includeIDPatterns = append(f.includeIDPatterns, idOrPattern)
		} else {
			f.includeIDs[idOrPattern] = struct{}{}
		}
	}

	f.excludeIDPatterns = nil
	f.excludeIDs = make(map[string]struct{}, len(f.ExcludeIDs))
	for _, p := range f.ExcludeIDs {
		idOrPattern := strings.ToLower(p)
		if strings.ContainsAny(idOrPattern, "*?[") {
			f.excludeIDPatterns = append(f.excludeIDPatterns, idOrPattern)
		} else {
			f.excludeIDs[idOrPattern] = struct{}{}
		}
	}
}

// normalizeFilterValues returns a copy of values lowercased and trimmed, to
// mirror the normalization template metadata goes through when it is parsed.
// A copy keeps the caller's slice (e.g. the loader config) untouched.
func normalizeFilterValues(values []string) []string {
	if len(values) == 0 {
		return values
	}
	normalized := make([]string, len(values))
	for i, value := range values {
		normalized[i] = strings.ToLower(strings.TrimSpace(value))
	}
	return normalized
}

// matchesIncludeID reports whether templateID matches any entry in includeIDs or includeIDPatterns.
func (f *Filter) matchesIncludeID(templateID string) bool {
	templateID = strings.ToLower(templateID)
	if _, ok := f.includeIDs[templateID]; ok {
		return true
	}

	for _, pattern := range f.includeIDPatterns {
		if matched, _ := filepath.Match(pattern, templateID); matched {
			return true
		}
	}

	return false
}

// matchesExcludeID reports whether templateID matches any entry in excludeIDs or excludeIDPatterns.
func (f *Filter) matchesExcludeID(templateID string) bool {
	templateID = strings.ToLower(templateID)
	if _, ok := f.excludeIDs[templateID]; ok {
		return true
	}

	for _, pattern := range f.excludeIDPatterns {
		if matched, _ := filepath.Match(pattern, templateID); matched {
			return true
		}
	}

	return false
}

// matchesPath checks if template path matches pattern.
func matchesPath(templatePath, pattern string) bool {
	templatePath = filepath.Clean(templatePath)
	pattern = filepath.Clean(pattern)

	if templatePath == pattern {
		return true
	}

	if strings.HasPrefix(templatePath, pattern+string(filepath.Separator)) {
		return true
	}

	matched, _ := filepath.Match(pattern, templatePath)

	return matched
}

// FilterFunc is a function that filters metadata.
type FilterFunc func(*Metadata) bool

// UnmarshalFilter creates a Filter from nuclei options.
func UnmarshalFilter(
	authors, tags, excludeTags, includeTags []string,
	ids, excludeIDs []string,
	includeTemplates, excludeTemplates []string,
	severities, excludeSeverities []string,
	protocolTypes, excludeProtocolTypes []string,
) (*Filter, error) {
	filter := &Filter{
		Authors:          authors,
		Tags:             tags,
		ExcludeTags:      excludeTags,
		IncludeTags:      includeTags,
		IDs:              ids,
		ExcludeIDs:       excludeIDs,
		IncludeTemplates: includeTemplates,
		ExcludeTemplates: excludeTemplates,
	}

	for _, sev := range severities {
		holder := &severity.Holder{}
		if err := holder.UnmarshalYAML(func(v interface{}) error {
			*v.(*string) = sev
			return nil
		}); err == nil {
			filter.Severities = append(filter.Severities, holder.Severity)
		}
	}

	for _, sev := range excludeSeverities {
		holder := &severity.Holder{}
		if err := holder.UnmarshalYAML(func(v interface{}) error {
			*v.(*string) = sev
			return nil
		}); err == nil {
			filter.ExcludeSeverities = append(filter.ExcludeSeverities, holder.Severity)
		}
	}

	for _, pt := range protocolTypes {
		holder := &types.TypeHolder{}
		if err := holder.UnmarshalYAML(func(v interface{}) error {
			*v.(*string) = pt
			return nil
		}); err == nil && holder.ProtocolType != types.InvalidProtocol {
			filter.ProtocolTypes = append(filter.ProtocolTypes, holder.ProtocolType)
		}
	}

	for _, pt := range excludeProtocolTypes {
		holder := &types.TypeHolder{}
		if err := holder.UnmarshalYAML(func(v interface{}) error {
			*v.(*string) = pt
			return nil
		}); err == nil && holder.ProtocolType != types.InvalidProtocol {
			filter.ExcludeProtocolTypes = append(filter.ExcludeProtocolTypes, holder.ProtocolType)
		}
	}

	return filter, nil
}

// UnmarshalFilterFunc creates a FilterFunc from filter criteria.
func UnmarshalFilterFunc(filter *Filter) FilterFunc {
	if filter == nil {
		return func(*Metadata) bool { return true }
	}

	return filter.Matches
}

// IsEmpty returns true if filter has no criteria set.
func (f *Filter) IsEmpty() bool {
	return len(f.Authors) == 0 &&
		len(f.Tags) == 0 &&
		len(f.ExcludeTags) == 0 &&
		len(f.IncludeTags) == 0 &&
		len(f.IDs) == 0 &&
		len(f.ExcludeIDs) == 0 &&
		len(f.IncludeTemplates) == 0 &&
		len(f.ExcludeTemplates) == 0 &&
		len(f.Severities) == 0 &&
		len(f.ExcludeSeverities) == 0 &&
		len(f.ProtocolTypes) == 0 &&
		len(f.ExcludeProtocolTypes) == 0
}

// String returns a human-readable representation of the filter.
func (f *Filter) String() string {
	var parts []string

	if len(f.Authors) > 0 {
		parts = append(parts, "authors="+strings.Join(f.Authors, ","))
	}

	if len(f.Tags) > 0 {
		parts = append(parts, "tags="+strings.Join(f.Tags, ","))
	}

	if len(f.ExcludeTags) > 0 {
		parts = append(parts, "exclude-tags="+strings.Join(f.ExcludeTags, ","))
	}

	if len(f.IDs) > 0 {
		parts = append(parts, "ids="+strings.Join(f.IDs, ","))
	}

	if len(f.ExcludeIDs) > 0 {
		parts = append(parts, "exclude-ids="+strings.Join(f.ExcludeIDs, ","))
	}

	if len(f.Severities) > 0 {
		sevs := make([]string, len(f.Severities))
		for i, s := range f.Severities {
			sevs[i] = s.String()
		}

		parts = append(parts, "severities="+strings.Join(sevs, ","))
	}

	if len(f.ProtocolTypes) > 0 {
		pts := make([]string, len(f.ProtocolTypes))
		for i, p := range f.ProtocolTypes {
			pts[i] = p.String()
		}

		parts = append(parts, "types="+strings.Join(pts, ","))
	}

	if len(parts) == 0 {
		return "filter=<nil>"
	}

	return "filter(" + strings.Join(parts, ", ") + ")"
}
