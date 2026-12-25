package authx

// HeaderNames returns the request header names written by strategy, when the
// strategy declares them. Strategies that only alter the query string do not
// return header names.
func HeaderNames(strategy AuthStrategy) []string {
	if strategy == nil {
		return nil
	}
	provider, ok := strategy.(interface{ HeaderNames() []string })
	if !ok {
		return nil
	}
	return provider.HeaderNames()
}

// HeaderNames returns the configured header names written by the strategy.
func (s *HeadersAuthStrategy) HeaderNames() []string {
	if s == nil || s.Data == nil {
		return nil
	}
	names := make([]string, 0, len(s.Data.Headers))
	for _, header := range s.Data.Headers {
		names = append(names, header.Key)
	}
	return names
}

// HeaderNames returns the header written by BasicAuthStrategy.
func (s *BasicAuthStrategy) HeaderNames() []string {
	return []string{"Authorization"}
}

// HeaderNames returns the header written by BearerTokenAuthStrategy.
func (s *BearerTokenAuthStrategy) HeaderNames() []string {
	return []string{"Authorization"}
}

// HeaderNames returns the header written by CookiesAuthStrategy.
func (s *CookiesAuthStrategy) HeaderNames() []string {
	return []string{"Cookie"}
}

// HeaderNames returns the header names written by the resolved dynamic
// strategies.
func (d *DynamicAuthStrategy) HeaderNames() []string {
	if d == nil {
		return nil
	}
	var names []string
	for _, strategy := range d.resolveStrategies() {
		names = append(names, HeaderNames(strategy)...)
	}
	return names
}
