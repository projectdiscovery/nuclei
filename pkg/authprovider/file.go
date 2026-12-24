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
	f.init()
	return f, nil
}

// init initializes the file auth provider
func (f *FileAuthProvider) init() {
	for _, _secret := range f.store.Secrets {
		secret := _secret // allocate copy of pointer
		if len(secret.DomainsRegex) > 0 {
			seenRegex := make(map[string]struct{}, len(secret.DomainsRegex))
			for _, domain := range secret.DomainsRegex {
				if _, dup := seenRegex[domain]; dup {
					continue
				}
				seenRegex[domain] = struct{}{}
				if f.compiled == nil {
					f.compiled = make(map[*regexp.Regexp][]authx.AuthStrategy)
				}
				compiled := f.compileRegex(domain)
				if compiled == nil {
					continue
				}
				f.compiled[compiled] = append(f.compiled[compiled], secret.GetStrategy())
			}
		}
		seenDomains := make(map[string]struct{}, len(secret.Domains))
		for _, domain := range secret.Domains {
			if f.domains == nil {
				f.domains = make(map[string][]authx.AuthStrategy)
			}
			domain = strings.TrimSpace(domain)
			domain = strings.TrimSuffix(domain, ":80")
			domain = strings.TrimSuffix(domain, ":443")
			key := strings.ToLower(domain)
			if _, dup := seenDomains[key]; dup {
				continue
			}
			seenDomains[key] = struct{}{}
			f.domains[domain] = append(f.domains[domain], secret.GetStrategy())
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
			strategy := &authx.DynamicAuthStrategy{
				Dynamic: dynamic,
				Secret:  secret,
			}

			seenRegex := make(map[string]struct{}, len(secret.DomainsRegex))
			for _, domain := range secret.DomainsRegex {
				if _, dup := seenRegex[domain]; dup {
					continue
				}
				seenRegex[domain] = struct{}{}
				if f.compiled == nil {
					f.compiled = make(map[*regexp.Regexp][]authx.AuthStrategy)
				}
				compiled := f.compileRegex(domain)
				if compiled == nil {
					continue
				}
				f.compiled[compiled] = append(f.compiled[compiled], strategy)
			}

			seenDomains := make(map[string]struct{}, len(secret.Domains))
			for _, domain := range secret.Domains {
				if f.domains == nil {
					f.domains = make(map[string][]authx.AuthStrategy)
				}
				domain = strings.TrimSpace(domain)
				domain = strings.TrimSuffix(domain, ":80")
				domain = strings.TrimSuffix(domain, ":443")
				key := strings.ToLower(domain)
				if _, dup := seenDomains[key]; dup {
					continue
				}
				seenDomains[key] = struct{}{}
				f.domains[domain] = append(f.domains[domain], strategy)
			}
		}
	}
}

func (f *FileAuthProvider) compileRegex(pattern string) *regexp.Regexp {
	if f.compiledPatterns == nil {
		f.compiledPatterns = make(map[string]*regexp.Regexp)
	}
	if compiled, ok := f.compiledPatterns[pattern]; ok {
		return compiled
	}
	compiled, err := regexp.Compile(pattern)
	if err != nil {
		return nil
	}
	f.compiledPatterns[pattern] = compiled
	return compiled
}

// LookupAddr looks up a given domain/address and returns appropriate auth strategy
func (f *FileAuthProvider) LookupAddr(addr string) []authx.AuthStrategy {
	var strategies []authx.AuthStrategy

	if strings.Contains(addr, ":") {
		// default normalization for host:port
		host, port, err := net.SplitHostPort(addr)
		if err == nil && (port == "80" || port == "443") {
			addr = host
		}
	}
	for domain, strategy := range f.domains {
		if strings.EqualFold(domain, addr) {
			strategies = append(strategies, strategy...)
		}
	}
	for compiled, strategy := range f.compiled {
		if compiled.MatchString(addr) {
			strategies = append(strategies, strategy...)
		}
	}

	return strategies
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

// Close drops any in-memory session captured by dynamic (auto-login) secrets so
// nuclei does not retain live session material after the scan. It is a no-op for
// static secrets and never contacts the target.
func (f *FileAuthProvider) Close() error {
	for i := range f.store.Dynamic {
		f.store.Dynamic[i].Close()
	}
	return nil
}
