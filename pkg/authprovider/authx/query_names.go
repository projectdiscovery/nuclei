package authx

import "strings"

// QueryNames returns the query parameter names written by strategy when it
// declares Query-based credentials. Strategies that do not write query
// parameters return nil.
func QueryNames(strategy AuthStrategy) []string {
	if strategy == nil {
		return nil
	}
	provider, ok := strategy.(interface{ QueryNames() []string })
	if !ok {
		return nil
	}
	return provider.QueryNames()
}

// QueryNames returns the configured query parameter names written by the
// strategy.
func (s *QueryAuthStrategy) QueryNames() []string {
	if s == nil || s.Data == nil {
		return nil
	}
	names := make([]string, 0, len(s.Data.Params))
	for _, param := range s.Data.Params {
		if name := strings.TrimSpace(param.Key); name != "" {
			names = append(names, name)
		}
	}
	return names
}

// QueryNames returns query parameter names from the resolved dynamic
// strategies.
func (d *DynamicAuthStrategy) QueryNames() []string {
	if d == nil {
		return nil
	}
	var names []string
	for _, strategy := range d.resolveStrategies() {
		names = append(names, QueryNames(strategy)...)
	}
	return names
}
