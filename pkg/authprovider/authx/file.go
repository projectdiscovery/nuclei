package authx

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/decrypt"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/utils/errkit"
	"github.com/projectdiscovery/utils/generic"
	stringsutil "github.com/projectdiscovery/utils/strings"
	"gopkg.in/yaml.v3"
)

type AuthType string

const (
	BasicAuth       AuthType = "BasicAuth"
	BearerTokenAuth AuthType = "BearerToken"
	HeadersAuth     AuthType = "Header"
	CookiesAuth     AuthType = "Cookie"
	QueryAuth       AuthType = "Query"
	// WebStorageAuth carries browser localStorage/sessionStorage to be seeded
	// into headless scan pages. It has no HTTP representation (its Apply is a
	// no-op) and is used to replay token-in-web-storage sessions (e.g. captured
	// via auth-capture) for SPA scans.
	WebStorageAuth AuthType = "WebStorage"
)

// SupportedAuthTypes returns the supported auth types
func SupportedAuthTypes() []string {
	return []string{
		string(BasicAuth),
		string(BearerTokenAuth),
		string(HeadersAuth),
		string(CookiesAuth),
		string(QueryAuth),
		string(WebStorageAuth),
	}
}

// Authx is a struct for secrets or credentials file
type Authx struct {
	ID      string       `json:"id" yaml:"id"`
	Info    AuthFileInfo `json:"info" yaml:"info"`
	Secrets []Secret     `json:"static" yaml:"static"`
	Dynamic []Dynamic    `json:"dynamic" yaml:"dynamic"`
}

type AuthFileInfo struct {
	Name        string `json:"name" yaml:"name"`
	Author      string `json:"author" yaml:"author"`
	Severity    string `json:"severity" yaml:"severity"`
	Description string `json:"description" yaml:"description"`
}

// Secret is a struct for secret or credential
type Secret struct {
	Type         string   `json:"type" yaml:"type"`
	Domains      []string `json:"domains" yaml:"domains"`
	DomainsRegex []string `json:"domains-regex" yaml:"domains-regex"`
	Headers      []KV     `json:"headers" yaml:"headers"` // Headers preserve exact casing (useful for case-sensitive APIs)
	Cookies      []Cookie `json:"cookies" yaml:"cookies"`
	Params       []KV     `json:"params" yaml:"params"`
	Username     string   `json:"username" yaml:"username"` // can be either email or username
	Password     string   `json:"password" yaml:"password"`
	Token        string   `json:"token" yaml:"token"` // Bearer Auth token
	// LocalStorage / SessionStorage carry browser web storage for WebStorageAuth
	// secrets, seeded into headless scan pages before page scripts run.
	LocalStorage    map[string]string `json:"local-storage" yaml:"local-storage"`
	SessionStorage  map[string]string `json:"session-storage" yaml:"session-storage"`
	skipCookieParse bool              `json:"-" yaml:"-"` // temporary flag to skip cookie parsing (used in dynamic secrets)
}

// GetStrategy returns the auth strategy for the secret
func (s *Secret) GetStrategy() AuthStrategy {
	switch {
	case strings.EqualFold(s.Type, string(BasicAuth)):
		return NewBasicAuthStrategy(s)
	case strings.EqualFold(s.Type, string(BearerTokenAuth)):
		return NewBearerTokenAuthStrategy(s)
	case strings.EqualFold(s.Type, string(HeadersAuth)):
		return NewHeadersAuthStrategy(s)
	case strings.EqualFold(s.Type, string(CookiesAuth)):
		return NewCookiesAuthStrategy(s)
	case strings.EqualFold(s.Type, string(QueryAuth)):
		return NewQueryAuthStrategy(s)
	case strings.EqualFold(s.Type, string(WebStorageAuth)):
		return NewWebStorageAuthStrategy(s.LocalStorage, s.SessionStorage)
	}
	return nil
}

// domainHost returns the host part of a declared domain, which is either a
// bare host or a host with a port.
func domainHost(domain string) string {
	domain = strings.TrimSpace(domain)
	if host, _, err := net.SplitHostPort(domain); err == nil {
		domain = host
	}
	// The same normalisation the provider keys a domain by: a root dot and the
	// brackets around an IPv6 literal are not part of the host.
	return strings.Trim(strings.TrimSuffix(domain, "."), "[]")
}

func (s *Secret) Validate() error {
	if !stringsutil.EqualFoldAny(s.Type, SupportedAuthTypes()...) {
		return fmt.Errorf("invalid type: %s", s.Type)
	}
	if len(s.Domains) == 0 && len(s.DomainsRegex) == 0 {
		return fmt.Errorf("domains or domains-regex cannot be empty")
	}
	// A domain has to name a host. A bare port such as ":80" passes the check
	// above and then registers nothing, so the secret is never fetched and its
	// fetch error is lost.
	for _, domain := range s.Domains {
		if strings.TrimSpace(domainHost(domain)) == "" {
			return fmt.Errorf("invalid domain: %s (no host)", domain)
		}
	}
	if len(s.DomainsRegex) > 0 {
		for _, domain := range s.DomainsRegex {
			_, err := regexp.Compile(domain)
			if err != nil {
				return fmt.Errorf("invalid domain regex: %s", domain)
			}
		}
	}

	switch {
	case strings.EqualFold(s.Type, string(BasicAuth)):
		if s.Username == "" {
			return fmt.Errorf("username cannot be empty in basic auth")
		}
		if s.Password == "" {
			return fmt.Errorf("password cannot be empty in basic auth")
		}
	case strings.EqualFold(s.Type, string(BearerTokenAuth)):
		if s.Token == "" {
			return fmt.Errorf("token cannot be empty in bearer token auth")
		}
	case strings.EqualFold(s.Type, string(HeadersAuth)):
		if len(s.Headers) == 0 {
			return fmt.Errorf("headers cannot be empty in headers auth")
		}
		for _, header := range s.Headers {
			if err := header.Validate(); err != nil {
				return fmt.Errorf("invalid header in headersAuth: %s", err)
			}
		}
	case strings.EqualFold(s.Type, string(CookiesAuth)):
		if len(s.Cookies) == 0 {
			return fmt.Errorf("cookies cannot be empty in cookies auth")
		}
		for i := range s.Cookies {
			// a pointer, not a copy: Parse fills in the name and value
			cookie := &s.Cookies[i]
			if cookie.Raw != "" && !s.skipCookieParse {
				if err := cookie.Parse(); err != nil {
					// name the entry by position, never by value
					return fmt.Errorf("invalid raw cookie in cookiesAuth (cookies[%d]): %s", i, err)
				}
			}
			if err := cookie.Validate(); err != nil {
				return fmt.Errorf("invalid cookie in cookiesAuth (cookies[%d]): %s", i, err)
			}
		}
	case strings.EqualFold(s.Type, string(WebStorageAuth)):
		if len(s.LocalStorage) == 0 && len(s.SessionStorage) == 0 {
			return fmt.Errorf("local-storage or session-storage cannot be empty in web storage auth")
		}
	case strings.EqualFold(s.Type, string(QueryAuth)):
		if len(s.Params) == 0 {
			return fmt.Errorf("query cannot be empty in query auth")
		}
		for _, query := range s.Params {
			if err := query.Validate(); err != nil {
				return fmt.Errorf("invalid query in queryAuth: %s", err)
			}
		}
	default:
		return fmt.Errorf("invalid type: %s", s.Type)
	}
	return nil
}

type KV struct {
	Key   string `json:"key" yaml:"key"` // Header key (preserves exact casing)
	Value string `json:"value" yaml:"value"`
}

func (k *KV) Validate() error {
	if k.Key == "" {
		return fmt.Errorf("key cannot be empty")
	}
	if k.Value == "" {
		return fmt.Errorf("value cannot be empty")
	}
	return nil
}

type Cookie struct {
	Key   string `json:"key" yaml:"key"`
	Value string `json:"value" yaml:"value"`
	Raw   string `json:"raw" yaml:"raw"`
	// Domain / Path / Secure preserve the cookie's protocol scope when captured
	// (e.g. from a headless login). Empty Domain/Path means "unscoped": the
	// cookie is attached to every request the secret's domains match, matching
	// historical nuclei behaviour for manually authored secrets.
	Domain string `json:"domain,omitempty" yaml:"domain,omitempty"`
	Path   string `json:"path,omitempty" yaml:"path,omitempty"`
	Secure bool   `json:"secure,omitempty" yaml:"secure,omitempty"`
}

func (c *Cookie) Validate() error {
	if c.Raw != "" {
		return nil
	}
	if c.Key == "" {
		return fmt.Errorf("key cannot be empty")
	}
	if c.Value == "" {
		return fmt.Errorf("value cannot be empty")
	}
	return nil
}

// Parse parses the cookie
// in raw the cookie is in format of
// Set-Cookie: <cookie-name>=<cookie-value>; Expires=<date>; Path=<path>; Domain=<domain_name>; Secure; HttpOnly
//
// The Set-Cookie prefix is optional and case-insensitive. The name ends at the
// first "=", so the value may contain "=" (base64 padding, for example). The
// returned error never contains the raw value, because it is usually a
// session secret.
func (c *Cookie) Parse() error {
	if c.Raw == "" {
		return fmt.Errorf("raw cookie cannot be empty")
	}
	tmp := strings.TrimSpace(c.Raw)
	if len(tmp) >= len(setCookiePrefix) && strings.EqualFold(tmp[:len(setCookiePrefix)], setCookiePrefix) {
		tmp = strings.TrimSpace(tmp[len(setCookiePrefix):])
	}
	// first element is the cookie name and value
	pair, _, _ := strings.Cut(tmp, ";")
	name, value, found := strings.Cut(pair, "=")
	name = strings.TrimSpace(name)
	if !found || name == "" {
		// never include c.Raw: it holds the session secret
		return fmt.Errorf("invalid raw cookie: expected name=value")
	}
	c.Key = name
	c.Value = strings.TrimSpace(value)
	return nil
}

const setCookiePrefix = "Set-Cookie:"

// GetAuthDataFromFile reads the auth data from file
func GetAuthDataFromFile(file string) (*Authx, error) {
	var data []byte

	ext := strings.TrimPrefix(filepath.Ext(file), ".")
	if !generic.EqualsAny(ext, "yml", "yaml", "json") {
		return nil, fmt.Errorf(`unsupported extensions: valid extensions are "yml", "yaml", and "json"; got %q`, ext)
	}

	data, err := decrypt.File(file, ext)
	if err != nil {
		if errors.Is(err, sops.MetadataNotFound) {
			data, err = os.ReadFile(file)
			if err != nil {
				return nil, fmt.Errorf("could not read secret file: %w", err)
			}
		} else {
			return nil, fmt.Errorf("could not decrypt file: %w", err)
		}
	}

	if ext == "yml" || ext == "yaml" {
		return GetAuthDataFromYAML(data)
	}

	return GetAuthDataFromJSON(data)
}

// GetTemplatePathsFromSecretFile reads the template IDs from the secret file
func GetTemplatePathsFromSecretFile(file string) ([]string, error) {
	auth, err := GetAuthDataFromFile(file)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, dynamic := range auth.Dynamic {
		// Auto-login dynamics have no template path; skip them so we don't try to
		// load an empty template.
		if dynamic.TemplatePath == "" {
			continue
		}
		paths = append(paths, dynamic.TemplatePath)
	}
	return paths, nil
}

// GetAuthDataFromYAML reads the auth data from yaml
func GetAuthDataFromYAML(data []byte) (*Authx, error) {
	var auth Authx
	err := yaml.Unmarshal(data, &auth)
	if err != nil {
		errorErr := errkit.FromError(err)
		errorErr.Msgf("could not unmarshal yaml")
		return nil, errorErr
	}
	return &auth, nil
}

// GetAuthDataFromJSON reads the auth data from json
func GetAuthDataFromJSON(data []byte) (*Authx, error) {
	var auth Authx
	err := json.Unmarshal(data, &auth)
	if err != nil {
		errorErr := errkit.FromError(err)
		errorErr.Msgf("could not unmarshal json")
		return nil, errorErr
	}
	return &auth, nil
}
