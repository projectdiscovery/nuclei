package authprovider

import (
	"net"
	"net/url"
	"regexp"
	"regexp/syntax"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/utils/errkit"
	urlutil "github.com/projectdiscovery/utils/url"
)

// FileAuthProvider is an auth provider for file based auth
// it accepts a secrets file and returns its provider
type FileAuthProvider struct {
	Path             string
	store            *authx.Authx
	compiledPatterns map[string]*regexp.Regexp
	// entries keeps every registered strategy in the order the secrets file
	// declares it. Strategies are applied one after another, so the last one
	// declared for a host is the one that wins, and that has to hold across
	// exact domains and domain regexes alike.
	entries []authEntry
}

// authEntry is one secret registered for one host it names: either an exact
// domain, or a compiled domain regex. An exact domain may also be scoped to a
// declared port: a custom port matches only itself, while a default port
// matches the host with no port or either default port.
type authEntry struct {
	domain  string
	port    string
	pattern *regexp.Regexp
	// retryFromLabel is true when a match that starts inside a label can be
	// retried at the next label boundary: the pattern anchors its own end and
	// asserts nothing about the text around the match, so a later start means
	// the same thing it does at the start of the host.
	retryFromLabel bool
	strategy       authx.AuthStrategy
}

// NewFileAuthProvider creates a new file based auth provider
func NewFileAuthProvider(path string, callback authx.LazyFetchSecret) (AuthProvider, error) {
	return NewFileAuthProviderWithOptions(path, callback, nil)
}

// NewFileAuthProviderWithOptions creates a new file based auth provider with
// optional scan-level auto-login runtime options.
func NewFileAuthProviderWithOptions(path string, callback authx.LazyFetchSecret, autoLoginOpts *authx.AutoLoginRuntimeOptions) (AuthProvider, error) {
	store, err := authx.GetAuthDataFromFile(path)
	if err != nil {
		return nil, err
	}
	return newProviderFromStore(path, store, callback, autoLoginOpts)
}

// NewStoreAuthProvider builds an auth provider from an already-constructed Authx
// store (e.g. one assembled from CLI flags rather than read from a file).
func NewStoreAuthProvider(store *authx.Authx, callback authx.LazyFetchSecret, autoLoginOpts *authx.AutoLoginRuntimeOptions) (AuthProvider, error) {
	return newProviderFromStore("", store, callback, autoLoginOpts)
}

// newProviderFromStore validates the store, installs fetch callbacks and builds
// the domain lookup indexes shared by the file- and store-based constructors.
func newProviderFromStore(path string, store *authx.Authx, callback authx.LazyFetchSecret, autoLoginOpts *authx.AutoLoginRuntimeOptions) (AuthProvider, error) {
	if store == nil || (len(store.Secrets) == 0 && len(store.Dynamic) == 0) {
		return nil, ErrNoSecrets
	}
	if callback == nil {
		// The lazy fetch callback is only required for template-based dynamic
		// secrets; auto-login dynamics resolve their session without a template.
		for _, dynamic := range store.Dynamic {
			if dynamic.AutoLogin == nil {
				return nil, errkit.New("lazy fetch callback is required for dynamic secrets")
			}
		}
	}
	for _, secret := range store.Secrets {
		if err := secret.Validate(); err != nil {
			errorErr := errkit.FromError(err)
			errorErr.Msgf("invalid secret in file: %s", path)
			return nil, errorErr
		}
	}
	for i, dynamic := range store.Dynamic {
		if err := dynamic.Validate(); err != nil {
			errorErr := errkit.FromError(err)
			errorErr.Msgf("invalid dynamic in file: %s", path)
			return nil, errorErr
		}
		if dynamic.AutoLogin != nil {
			// Auto-login resolves its session via the form-login engine rather
			// than a template, so it uses a dedicated callback.
			dynamic.SetAutoLoginCallback(autoLoginOpts)
		} else {
			dynamic.SetLazyFetchCallback(callback)
		}
		store.Dynamic[i] = dynamic
	}
	f := &FileAuthProvider{Path: path, store: store}
	if err := f.init(); err != nil {
		return nil, err
	}
	return f, nil
}

// init initializes the file auth provider
func (f *FileAuthProvider) init() error {
	for i := range f.store.Secrets {
		secret := &f.store.Secrets[i]
		if err := f.addSecret(secret, secret.GetStrategy()); err != nil {
			return err
		}
	}
	for _, dynamic := range f.store.Dynamic {
		var secrets []*authx.Secret
		if dynamic.Secret != nil {
			secrets = append(secrets, dynamic.Secret)
		}
		for _, secret := range dynamic.Secrets {
			if secret != nil {
				secrets = append(secrets, secret)
			}
		}

		for _, secret := range secrets {
			if err := f.addSecret(secret, &authx.DynamicAuthStrategy{
				Dynamic: dynamic,
				Secret:  secret,
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

// addSecret registers one secret's strategy for each domain and domain regex it
// declares. A secret that names the same host or pattern twice registers once.
func (f *FileAuthProvider) addSecret(secret *authx.Secret, strategy authx.AuthStrategy) error {
	seenRegex := make(map[string]struct{}, len(secret.DomainsRegex))
	for _, pattern := range secret.DomainsRegex {
		if _, dup := seenRegex[pattern]; dup {
			continue
		}
		seenRegex[pattern] = struct{}{}
		if err := f.addPattern(pattern, strategy); err != nil {
			return err
		}
	}

	// A domain with no port applies on every port, so a port the same secret
	// declares for that host is already covered and registers as the same entry.
	everyPort := make(map[string]struct{}, len(secret.Domains))
	for _, domain := range secret.Domains {
		if host, port := splitHostPort(domain); port == "" {
			everyPort[strings.ToLower(host)] = struct{}{}
		}
	}

	seenDomains := make(map[string]struct{}, len(secret.Domains))
	for _, domain := range secret.Domains {
		host, port := splitHostPort(domain)
		key := strings.ToLower(host)
		if key == "" {
			continue
		}
		if _, all := everyPort[key]; all {
			port = ""
		}
		dedupePort := port
		if isDefaultPort(port) {
			dedupePort = ""
		}
		dedupeKey := key + "\x00" + dedupePort
		if _, dup := seenDomains[dedupeKey]; dup {
			continue
		}
		seenDomains[dedupeKey] = struct{}{}
		f.addDomain(key, port, strategy)
	}
	return nil
}

// addPattern registers strategy for a domain regex, once per pattern, in the
// order the secrets file declares them.
func (f *FileAuthProvider) addPattern(pattern string, strategy authx.AuthStrategy) error {
	compiled, err := f.compileRegex(pattern)
	if err != nil {
		errorErr := errkit.FromError(err)
		errorErr.Msgf("invalid domain regex in secrets file: %s", f.Path)
		return errorErr
	}
	endAnchored, contextAssertion := patternAnchors(pattern)
	f.entries = append(f.entries, authEntry{pattern: compiled, retryFromLabel: endAnchored && !contextAssertion, strategy: strategy})
	return nil
}

// addDomain registers strategy for a declared domain, keyed by the host a
// lookup compares against: lower case, without a port or a root dot. A
// declared port scopes the entry to that port.
func (f *FileAuthProvider) addDomain(key, port string, strategy authx.AuthStrategy) {
	if key == "" {
		return
	}
	f.entries = append(f.entries, authEntry{domain: key, port: port, strategy: strategy})
}

func (f *FileAuthProvider) compileRegex(pattern string) (*regexp.Regexp, error) {
	if f.compiledPatterns == nil {
		f.compiledPatterns = make(map[string]*regexp.Regexp)
	}
	if compiled, ok := f.compiledPatterns[pattern]; ok {
		return compiled, nil
	}
	compiled, err := regexp.Compile(anchorPattern(pattern))
	if err != nil {
		return nil, err
	}
	f.compiledPatterns[pattern] = compiled
	return compiled, nil
}

// anchorPattern wraps a domain regex so it has to match the whole host. A
// domain regex is written to name a host, and an unanchored match also accepts
// the hosts that merely contain it: "example\.com" matched
// "example.com.attacker.test" and "notexample.com", which would send the secret
// to them.
//
// A pattern may end inside a \Q...\E quoted literal, which quotes the closing
// group and anchor too and makes the anchored expression fail to compile, so
// the literal is closed first. A pattern with its own end anchor keeps its
// start free and still anchors every branch at the end, and its match has to
// start at a label (see startsAtLabel), while every other pattern is anchored
// at both ends.
func anchorPattern(pattern string) string {
	if hasUnclosedQuotedLiteral(pattern) {
		pattern += `\E`
	}
	if endsWithAnchor(pattern) {
		return `(?:` + pattern + `)$`
	}
	return `^(?:` + pattern + `)$`
}

// hasUnclosedQuotedLiteral reports whether pattern ends inside a \Q literal.
func hasUnclosedQuotedLiteral(pattern string) bool {
	quoted := false
	for i := 0; i < len(pattern); i++ {
		if pattern[i] != '\\' || i+1 >= len(pattern) {
			continue
		}
		next := pattern[i+1]
		if quoted {
			if next == 'E' {
				quoted = false
				i++
			}
			continue
		}
		switch next {
		case 'Q':
			quoted = true
		case 'E':
			quoted = false
		}
		i++
	}
	return quoted
}

// endsWithAnchor reports whether pattern ends with an end-of-host anchor, which
// is $ or \z, including when the anchor sits inside a group or inside the last
// branch of an alternation. Reading the pattern structurally keeps
// "(?:example\.com$)" and "example\.com\z" from being anchored at the start as
// well, which would stop them matching the subdomains they name.
func endsWithAnchor(pattern string) bool {
	endAnchored, _ := patternAnchors(pattern)
	return endAnchored
}

// patternAnchors reports how a domain regex anchors itself: whether it anchors
// its end, and whether it asserts anything about the text around the match.
func patternAnchors(pattern string) (endAnchored, startAnchored bool) {
	parsed, err := syntax.Parse(pattern, syntax.Perl)
	if err != nil {
		// An invalid pattern is refused when it is compiled; until then it is
		// treated as having no anchors of its own.
		return false, false
	}
	return endsWithEndAnchor(parsed), hasContextAssertion(parsed)
}

// hasContextAssertion reports whether any part of re asserts something about
// the text around the match: the start of the host or a word boundary. Slicing
// the host rebases both, so a pattern that asserts either is not retried at a
// later start.
func hasContextAssertion(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpBeginText, syntax.OpBeginLine, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	}
	for _, sub := range re.Sub {
		if hasContextAssertion(sub) {
			return true
		}
	}
	return false
}

// isZeroWidth reports whether re matches without consuming input, which leaves
// the end of the expression where it was.
func isZeroWidth(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEmptyMatch, syntax.OpWordBoundary, syntax.OpNoWordBoundary:
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && isZeroWidth(re.Sub[0])
	}
	return false
}

// endsWithEndAnchor reports whether re can only end at the end of the host.
func endsWithEndAnchor(re *syntax.Regexp) bool {
	switch re.Op {
	case syntax.OpEndText, syntax.OpEndLine:
		return true
	case syntax.OpCapture:
		return len(re.Sub) == 1 && endsWithEndAnchor(re.Sub[0])
	case syntax.OpConcat:
		// A zero-width assertion after the anchor, as in "example\.com$\b", does
		// not change where the pattern ends, so it is skipped.
		for i := len(re.Sub) - 1; i >= 0; i-- {
			if isZeroWidth(re.Sub[i]) {
				continue
			}
			return endsWithEndAnchor(re.Sub[i])
		}
		return false
	case syntax.OpAlternate:
		// One anchored branch anchors the whole pattern at the end: the wrapper
		// this decides on anchors every branch there, which is what keeps
		// "foo\.com|bar\.com$" from accepting "foo.com.attacker.test".
		for _, sub := range re.Sub {
			if endsWithEndAnchor(sub) {
				return true
			}
		}
		return false
	}
	return false
}

// LookupAddr looks up a given domain/address and returns appropriate auth strategy
func (f *FileAuthProvider) LookupAddr(addr string) []authx.AuthStrategy {
	var strategies []authx.AuthStrategy

	// An exact domain matches the host without case and keeps its declared
	// port scope. A domain regex sees the host as written, with its other
	// spellings and port.
	rawHost, port := splitHostPort(addr)
	key := strings.ToLower(rawHost)
	for _, entry := range f.entries {
		if entry.domain != "" {
			if entry.domain == key && portMatches(entry.port, port) {
				strategies = append(strategies, entry.strategy)
			}
			continue
		}
		if matchesDomainRegex(entry.pattern, entry.retryFromLabel, rawHost, port) {
			strategies = append(strategies, entry.strategy)
		}
	}

	return strategies
}

// portMatches reports whether a lookup port selects an entry declared for
// declaredPort. A domain with no port applies on every port, a default port
// applies on no port or either default port, and any other port only itself.
func portMatches(declaredPort, port string) bool {
	if declaredPort == "" {
		return true
	}
	if declaredPort == port {
		return true
	}
	return isDefaultPort(declaredPort) && (port == "" || isDefaultPort(port))
}

func isDefaultPort(port string) bool {
	return port == "80" || port == "443"
}

// matchesDomainRegex matches a domain regex against the host as written and
// the other spellings that select the same host: with its root dot,
// bracketed IPv6 form, and the host with its port.
func matchesDomainRegex(pattern *regexp.Regexp, retryFromLabel bool, host, port string) bool {
	candidates := []string{host}
	if strings.Contains(host, ":") {
		candidates = append(candidates, "["+host+"]")
		if port != "" {
			candidates = append(candidates, net.JoinHostPort(host, port))
		}
	} else {
		candidates = append(candidates, host+".")
		if port != "" {
			candidates = append(candidates, host+":"+port, host+"."+":"+port)
		}
	}
	for _, candidate := range candidates {
		if matchAtLabel(pattern, candidate, retryFromLabel) {
			return true
		}
	}
	return false
}

// matchAtLabel reports whether pattern matches candidate at a whole host label.
// Go reports the leftmost match only, so a pattern whose first branch starts
// inside a label hides the branch that does name the host: for
// `api\.example\.com|example\.com$` and "notapi.example.com" the leftmost match
// starts inside "notapi", and the suffix that matches starts at the next label.
// Only a pattern that anchors its end and asserts nothing about the text around
// the match is retried: a slice rebases "^" and \b, so retrying a pattern with
// either would let "^example\\.com$" match the tail of "notexample.com".
func matchAtLabel(pattern *regexp.Regexp, candidate string, retryFromLabel bool) bool {
	for offset := 0; offset <= len(candidate); {
		loc := pattern.FindStringIndex(candidate[offset:])
		if loc == nil {
			return false
		}
		start := offset + loc[0]
		if startsAtLabel(candidate, start) {
			return true
		}
		if !retryFromLabel {
			return false
		}
		offset = start + 1
	}
	return false
}

// startsAtLabel reports whether a match starting at index start begins a whole
// host label. A pattern with its own end anchor keeps its start free, so it
// still matches the subdomains of the host it names, but a match that starts
// inside a label, as "example\.com$" does in "notexample.com", names another
// host. An empty match at the end of the host names no host at all.
func startsAtLabel(candidate string, start int) bool {
	if start == 0 {
		return true
	}
	if start >= len(candidate) {
		return false
	}
	return candidate[start] == '.' || candidate[start-1] == '.'
}

// splitHostPort returns the host part of addr and its declared port, with the
// host in the form the provider keys its domains by: no brackets, and a
// trailing root dot removed so "example.com" and "example.com." are one host.
func splitHostPort(addr string) (host, port string) {
	addr = strings.TrimSpace(addr)
	host = addr
	if h, p, err := net.SplitHostPort(addr); err == nil {
		host, port = h, p
	}
	host = strings.Trim(host, "[]")
	host = strings.TrimSuffix(host, ".")
	return host, port
}

// LookupURL looks up a given URL and returns appropriate auth strategy
func (f *FileAuthProvider) LookupURL(u *url.URL) []authx.AuthStrategy {
	return f.LookupAddr(u.Host)
}

// LookupURLX looks up a given URL and returns appropriate auth strategy
func (f *FileAuthProvider) LookupURLX(u *urlutil.URL) []authx.AuthStrategy {
	return f.LookupAddr(u.Host)
}

// GetTemplatePaths returns the template path for the auth provider
func (f *FileAuthProvider) GetTemplatePaths() []string {
	res := []string{}
	for _, dynamic := range f.store.Dynamic {
		if dynamic.TemplatePath != "" {
			res = append(res, dynamic.TemplatePath)
		}
	}
	return res
}

// PreFetchSecrets pre-fetches the secrets from the auth provider
func (f *FileAuthProvider) PreFetchSecrets() error {
	fetched := make(map[*authx.DynamicAuthStrategy]struct{})
	for _, entry := range f.entries {
		val, ok := entry.strategy.(*authx.DynamicAuthStrategy)
		if !ok {
			continue
		}
		if _, done := fetched[val]; done {
			continue
		}
		fetched[val] = struct{}{}
		if err := val.Dynamic.Fetch(false); err != nil {
			return err
		}
	}
	return nil
}

// Close drops any in-memory session captured by dynamic (auto-login) secrets so
// nuclei does not retain live session material after the scan. It is a no-op for
// static secrets and never contacts the target.
func (f *FileAuthProvider) Close() error {
	for i := range f.store.Dynamic {
		f.store.Dynamic[i].Close()
	}
	return nil
}
