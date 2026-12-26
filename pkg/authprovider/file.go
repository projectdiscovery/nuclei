package authprovider

import (
	"net"
	"net/url"
	"regexp"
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
	compiled         map[*regexp.Regexp][]authx.AuthStrategy
	compiledPatterns map[string]*regexp.Regexp
	domains          map[string][]authx.AuthStrategy
	// patternOrder keeps the compiled patterns in the order the secrets file
	// declares them, so a host several secrets match gets their strategies in
	// that order instead of the order a map happens to iterate in.
	patternOrder []*regexp.Regexp
}

// NewFileAuthProvider creates a new file based auth provider
func NewFileAuthProvider(path string, callback authx.LazyFetchSecret) (AuthProvider, error) {
	store, err := authx.GetAuthDataFromFile(path)
	if err != nil {
		return nil, err
	}
	if len(store.Secrets) == 0 && len(store.Dynamic) == 0 {
		return nil, ErrNoSecrets
	}
	if len(store.Dynamic) > 0 && callback == nil {
		return nil, errkit.New("lazy fetch callback is required for dynamic secrets")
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
		dynamic.SetLazyFetchCallback(callback)
		store.Dynamic[i] = dynamic
	}
	f := &FileAuthProvider{Path: path, store: store}
	f.init()
	return f, nil
}

// init initializes the file auth provider
func (f *FileAuthProvider) init() {
	for i := range f.store.Secrets {
		secret := &f.store.Secrets[i]
		f.addSecret(secret, secret.GetStrategy())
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
			f.addSecret(secret, &authx.DynamicAuthStrategy{
				Dynamic: dynamic,
				Secret:  secret,
			})
		}
	}
}

// addSecret registers one secret's strategy for each domain and domain regex it
// declares. A secret that names the same host or pattern twice registers once.
func (f *FileAuthProvider) addSecret(secret *authx.Secret, strategy authx.AuthStrategy) {
	seenRegex := make(map[string]struct{}, len(secret.DomainsRegex))
	for _, pattern := range secret.DomainsRegex {
		if _, dup := seenRegex[pattern]; dup {
			continue
		}
		seenRegex[pattern] = struct{}{}
		f.addPattern(pattern, strategy)
	}

	seenDomains := make(map[string]struct{}, len(secret.Domains))
	for _, domain := range secret.Domains {
		key := strings.ToLower(hostOnly(domain))
		if _, dup := seenDomains[key]; dup {
			continue
		}
		seenDomains[key] = struct{}{}
		f.addDomain(key, strategy)
	}
}

// addPattern registers strategy for a domain regex, once per pattern, in the
// order the secrets file declares them.
func (f *FileAuthProvider) addPattern(pattern string, strategy authx.AuthStrategy) {
	compiled := f.compileRegex(pattern)
	if compiled == nil {
		return
	}
	if f.compiled == nil {
		f.compiled = make(map[*regexp.Regexp][]authx.AuthStrategy)
	}
	if _, seen := f.compiled[compiled]; !seen {
		f.patternOrder = append(f.patternOrder, compiled)
	}
	f.compiled[compiled] = append(f.compiled[compiled], strategy)
}

// addDomain registers strategy for a declared domain, keyed by the host a
// lookup compares against: lower case, without a port or a root dot.
func (f *FileAuthProvider) addDomain(key string, strategy authx.AuthStrategy) {
	if key == "" {
		return
	}
	if f.domains == nil {
		f.domains = make(map[string][]authx.AuthStrategy)
	}
	f.domains[key] = append(f.domains[key], strategy)
}

func (f *FileAuthProvider) compileRegex(pattern string) *regexp.Regexp {
	if f.compiledPatterns == nil {
		f.compiledPatterns = make(map[string]*regexp.Regexp)
	}
	if compiled, ok := f.compiledPatterns[pattern]; ok {
		return compiled
	}
	// The pattern is anchored to the whole host. A domain regex is written to
	// name a host, and an unanchored match also accepts the hosts that merely
	// contain it: "example\.com" matched "example.com.attacker.test" and
	// "notexample.com", which would send the secret to them.
	compiled, err := regexp.Compile(`^(?:` + pattern + `)$`)
	if err != nil {
		return nil
	}
	f.compiledPatterns[pattern] = compiled
	return compiled
}

// LookupAddr looks up a given domain/address and returns appropriate auth strategy
func (f *FileAuthProvider) LookupAddr(addr string) []authx.AuthStrategy {
	var strategies []authx.AuthStrategy

	// A secret names a host, not a port: the same host reached on another port
	// is the same host, and a domain regex must not see the port either.
	host := hostOnly(addr)
	if strategy, ok := f.domains[strings.ToLower(host)]; ok {
		strategies = append(strategies, strategy...)
	}
	for _, compiled := range f.patternOrder {
		if compiled.MatchString(host) {
			strategies = append(strategies, f.compiled[compiled]...)
		}
	}

	return strategies
}

// hostOnly returns the host part of addr, without its port, in the form the
// provider keys its domains by: no brackets, and a trailing root dot removed so
// "example.com" and "example.com." are one host.
func hostOnly(addr string) string {
	addr = strings.TrimSpace(addr)
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	addr = strings.Trim(addr, "[]")
	return strings.TrimSuffix(addr, ".")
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
	for _, ss := range f.domains {
		for _, s := range ss {
			if val, ok := s.(*authx.DynamicAuthStrategy); ok {
				if err := val.Dynamic.Fetch(false); err != nil {
					return err
				}
			}
		}
	}
	for _, ss := range f.compiled {
		for _, s := range ss {
			if val, ok := s.(*authx.DynamicAuthStrategy); ok {
				if err := val.Dynamic.Fetch(false); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
