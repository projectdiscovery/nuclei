package runner

import (
	"bufio"
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/authx"
	"github.com/projectdiscovery/nuclei/v3/pkg/authprovider/autologin"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/disk"
	"github.com/projectdiscovery/nuclei/v3/pkg/catalog/loader"
	"github.com/projectdiscovery/nuclei/v3/pkg/output"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/generators"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/helpers/writer"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/protocolstate"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	headlessprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/headless"
	httpprotocol "github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http/httpclientpool"
	"github.com/projectdiscovery/nuclei/v3/pkg/scan"
	"github.com/projectdiscovery/nuclei/v3/pkg/templates"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/utils/env"
	"github.com/projectdiscovery/utils/errkit"
)

type AuthLazyFetchOptions struct {
	TemplateStore *loader.Store
	ExecOpts      *protocols.ExecutorOptions
	OnError       func(error)
}

// GetAuthTmplStore create new loader for loading auth templates
func GetAuthTmplStore(opts *types.Options, catalog catalog.Catalog, execOpts *protocols.ExecutorOptions) (*loader.Store, error) {
	tmpls := []string{}
	for _, file := range opts.SecretsFile {
		data, err := authx.GetTemplatePathsFromSecretFile(file)
		if err != nil {
			return nil, errkit.Wrap(err, "failed to get template paths from secrets file")
		}
		tmpls = append(tmpls, data...)
	}
	// The auth store only wants the secret-file templates. Copy first so
	// this scoping cannot clear Templates, ExcludeTags, or the other filters
	// on the caller's options. The CLI already copies; the SDK passes the
	// engine options directly.
	scoped := opts.Copy()
	scoped.Templates = tmpls
	scoped.Workflows = nil
	scoped.RemoteTemplateDomainList = nil
	scoped.TemplateURLs = nil
	scoped.WorkflowURLs = nil
	scoped.ExcludedTemplates = nil
	scoped.Tags = nil
	scoped.ExcludeTags = nil
	scoped.IncludeTemplates = nil
	scoped.Authors = nil
	scoped.Severities = nil
	scoped.ExcludeSeverities = nil
	scoped.IncludeTags = nil
	scoped.IncludeIds = nil
	scoped.ExcludeIds = nil
	scoped.Protocols = nil
	scoped.ExcludeProtocols = nil
	scoped.IncludeConditions = nil
	cfg := loader.NewConfig(scoped, catalog, execOpts)
	cfg.StoreId = loader.AuthStoreId
	store, err := loader.New(cfg)
	if err != nil {
		return nil, errkit.Wrap(err, "failed to initialize dynamic auth templates store")
	}
	return store, nil
}

// captureOnceStoreFromOptions launches a visible browser at -auth-login-url,
// lets the user log in manually (pressing Enter in the terminal when done) and
// builds an in-memory static auth store from the captured session (cookies and
// an optional token), scoped to the login host. Unlike auto-login this captures
// a point-in-time session with no automated re-authentication.
func captureOnceStoreFromOptions(opts *types.Options) (*authx.Authx, error) {
	u, err := url.Parse(opts.AuthLoginURL)
	if err != nil {
		return nil, errkit.Wrap(err, "invalid -auth-login-url")
	}
	if u.Host == "" {
		return nil, errkit.New("capture-once: -auth-login-url is required and must include a host")
	}

	rt := buildAutoLoginRuntimeOptions(opts)
	cfg := autologin.Config{
		LoginURL:           opts.AuthLoginURL,
		Proxy:              rt.Proxy,
		CDPEndpoint:        rt.CDPEndpoint,
		UseInstalledChrome: rt.UseInstalledChrome,
		UserAgent:          rt.UserAgent,
		CustomHeaders:      rt.CustomHeaders,
		IsHostAllowed:      rt.IsHostAllowed,
	}

	ready := func(ctx context.Context) error {
		fmt.Fprintf(os.Stderr, "[auth-capture] Log in to %s in the opened browser window, then press Enter here to capture the session...", opts.AuthLoginURL)
		reader := bufio.NewReader(os.Stdin)
		done := make(chan error, 1)
		go func() {
			_, rerr := reader.ReadString('\n')
			done <- rerr
		}()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case rerr := <-done:
			return rerr
		}
	}

	session, err := autologin.CaptureOnce(context.Background(), cfg, ready)
	if err != nil {
		return nil, err
	}
	return captureSessionToStore(session, u.Host)
}

// captureSessionToStore converts a captured login session into a static auth
// store scoped to host: cookies as a Cookie secret, an extracted token as a
// BearerToken secret, and any web storage as a WebStorage secret (replayed into
// headless scan pages). It is split out from captureOnceStoreFromOptions so the
// session->store mapping is unit-testable without driving a browser.
func captureSessionToStore(session *autologin.Session, host string) (*authx.Authx, error) {
	if session == nil {
		return nil, errkit.New("capture-once: nil session")
	}
	var secrets []authx.Secret
	if len(session.Cookies) > 0 {
		cookies := make([]authx.Cookie, 0, len(session.Cookies))
		domains := []string{host}
		for _, c := range session.Cookies {
			cookies = append(cookies, authx.Cookie{
				Key:    c.Name,
				Value:  c.Value,
				Domain: c.Domain,
				Path:   c.Path,
				Secure: c.Secure,
			})
			if d := strings.TrimPrefix(strings.TrimSpace(c.Domain), "."); d != "" && !strings.EqualFold(d, host) {
				found := false
				for _, existing := range domains {
					if strings.EqualFold(existing, d) {
						found = true
						break
					}
				}
				if !found {
					domains = append(domains, d)
				}
			}
		}
		secrets = append(secrets, authx.Secret{
			Type:    string(authx.CookiesAuth),
			Domains: domains,
			Cookies: cookies,
		})
	}
	if session.Token != "" {
		secrets = append(secrets, authx.Secret{
			Type:    string(authx.BearerTokenAuth),
			Domains: []string{host},
			Token:   session.Token,
		})
	}
	if len(session.LocalStorage) > 0 || len(session.SessionStorage) > 0 {
		// Carry captured web storage so a token-in-web-storage SPA session
		// replays into headless scan pages (HTTP scans ignore this secret).
		secrets = append(secrets, authx.Secret{
			Type:           string(authx.WebStorageAuth),
			Domains:        []string{host},
			LocalStorage:   session.LocalStorage,
			SessionStorage: session.SessionStorage,
		})
	}
	if len(secrets) == 0 {
		return nil, errkit.New("capture-once: captured session had no replayable cookies, token or web storage")
	}
	for i := range secrets {
		if err := secrets[i].Validate(); err != nil {
			return nil, errkit.Wrap(err, "capture-once: invalid captured secret")
		}
	}
	return &authx.Authx{ID: "cli-capture-once", Secrets: secrets}, nil
}

// buildAutoLoginRuntimeOptions maps scan-level options into the auto-login
// runtime options so a (headless) auto-login uses the same identity and network
// path as the scan: user-agent and custom headers (-H), proxy, CDP endpoint,
// network policy and Chrome settings.
func buildAutoLoginRuntimeOptions(opts *types.Options) *authx.AutoLoginRuntimeOptions {
	// Mirror the proxy precedence used everywhere else in the codebase (HTTP
	// proxy first, SOCKS as fallback) so a SOCKS-proxied scan does not silently
	// bypass the proxy during auto-login.
	proxy := opts.AliveHttpProxy
	if proxy == "" {
		proxy = opts.AliveSocksProxy
	}
	rt := &authx.AutoLoginRuntimeOptions{
		Proxy:              proxy,
		CDPEndpoint:        opts.CDPEndpoint,
		UseInstalledChrome: opts.UseInstalledChrome,
		ShowBrowser:        opts.ShowBrowser,
		IsHostAllowed:      autoLoginHostAllowed(opts),
	}
	for _, header := range opts.CustomHeaders {
		parts := strings.SplitN(header, ":", 2)
		if len(parts) != 2 {
			continue
		}
		key := strings.TrimSpace(parts[0])
		value := strings.TrimSpace(parts[1])
		if key == "" || value == "" {
			continue
		}
		if strings.EqualFold(key, "User-Agent") {
			rt.UserAgent = value
			continue
		}
		if rt.CustomHeaders == nil {
			rt.CustomHeaders = map[string]string{}
		}
		rt.CustomHeaders[key] = value
	}
	return rt
}

// autoLoginHostAllowed adapts nuclei's network policy to the login browser's
// host callback. Only http(s) and ws(s) URLs are checked, matching the
// headless engine's host validation; other schemes (data:, blob:) pass.
func autoLoginHostAllowed(opts *types.Options) func(rawURL string) bool {
	return func(rawURL string) bool {
		if opts == nil {
			return true
		}
		u, err := url.Parse(rawURL)
		if err != nil {
			return false
		}
		switch strings.ToLower(u.Scheme) {
		case "http", "https", "ws", "wss":
			return protocolstate.IsHostAllowed(opts.ExecutionId, rawURL)
		default:
			return true
		}
	}
}

// autoLoginHTTPClient returns the nuclei HTTP client of the scan's execution
// id. The HTTP auto-login reuses its transport, so the login requests go
// through nuclei's dialer like every scan request: network policy (-lna,
// excluded hosts), resolvers and proxy. autologin.Login still uses its own
// cookie jar and cross-origin redirect guard on top of that transport.
func autoLoginHTTPClient(opts *types.Options) (*http.Client, error) {
	client, err := httpclientpool.Get(opts, &httpclientpool.Configuration{}, "")
	if err != nil {
		return nil, err
	}
	if client == nil || client.HTTPClient == nil {
		return nil, errkit.New("auto-login: nuclei http client is not available")
	}
	return client.HTTPClient, nil
}

// autoLoginStoreFromOptions assembles an in-memory Authx store containing a
// single auto-login dynamic secret built from the -auth-login-url flag set. The
// captured session is scoped to the login URL's host.
func autoLoginStoreFromOptions(opts *types.Options) (*authx.Authx, error) {
	username, password := authCredentialsFromOptions(opts)
	// The login URL may be supplied directly (-auth-login-url) or derived from a
	// recording's first navigate step; resolve the host scope from whichever is
	// available.
	loginURL := opts.AuthLoginURL
	if loginURL == "" && opts.AuthRecording != "" {
		steps, err := autologin.StepsFromRecordingFile(opts.AuthRecording, username, password)
		if err != nil {
			return nil, err
		}
		loginURL = autologin.FirstNavigateURL(steps)
	}
	u, err := url.Parse(loginURL)
	if err != nil {
		return nil, errkit.Wrap(err, "invalid auto-login url")
	}
	if u.Host == "" {
		return nil, errkit.New("auto-login: could not determine host (set -auth-login-url or provide a recording with a navigate step)")
	}
	reauthCodes, err := parseStatusCodes(opts.AuthReauthStatusCodes)
	if err != nil {
		return nil, err
	}
	return &authx.Authx{
		ID: "cli-auto-login",
		Dynamic: []authx.Dynamic{
			{
				Secret: &authx.Secret{Domains: []string{u.Host}},
				// Session lifecycle: re-run the login on the configured expiry
				// status codes and/or once the session ages past the interval, so
				// a long scan does not silently continue with a dead session.
				RefreshInterval:   opts.AuthRefreshInterval,
				ReauthStatusCodes: reauthCodes,
				AutoLogin: &authx.AutoLoginConfig{
					LoginURL:      loginURL,
					Username:      username,
					Password:      password,
					UsernameField: opts.AuthUsernameField,
					PasswordField: opts.AuthPasswordField,
					Headless:      opts.AuthHeadless,
					Recording:     opts.AuthRecording,
				},
			},
		},
	}, nil
}

// authCredentialsFromOptions resolves CLI credentials, preferring flag values
// and falling back to NUCLEI_AUTH_PASSWORD so the password need not appear on
// the process argv / shell history.
func authCredentialsFromOptions(opts *types.Options) (username, password string) {
	username = opts.AuthUsername
	password = opts.AuthPassword
	if password == "" {
		password = os.Getenv("NUCLEI_AUTH_PASSWORD")
	}
	return username, password
}

// parseStatusCodes parses a comma-separated list of HTTP status codes (e.g.
// "401,403") into a slice of ints. An empty string yields a nil slice.
func parseStatusCodes(raw string) ([]int, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var codes []int
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		code, err := strconv.Atoi(part)
		if err != nil {
			return nil, errkit.Wrapf(err, "invalid -auth-reauth-status-codes value %q", part)
		}
		if code < 100 || code > 599 {
			return nil, errkit.Newf("invalid -auth-reauth-status-codes value %q: must be a valid HTTP status code", part)
		}
		codes = append(codes, code)
	}
	return codes, nil
}

// GetLazyAuthFetchCallback returns a lazy fetch callback for auth secrets
func GetLazyAuthFetchCallback(opts *AuthLazyFetchOptions) authx.LazyFetchSecret {
	return func(d *authx.Dynamic) error {
		tmpls, err := opts.TemplateStore.LoadTemplates([]string{d.TemplatePath})
		if err != nil {
			return fmt.Errorf("failed to load templates: %w", err)
		}
		if len(tmpls) == 0 {
			return fmt.Errorf("%w for path: %s", disk.ErrNoTemplatesFound, d.TemplatePath)
		}
		if len(tmpls) > 1 {
			return fmt.Errorf("multiple templates found for path: %s", d.TemplatePath)
		}
		data := map[string]interface{}{}
		tmpl := tmpls[0]
		restore := skipSecretFileOnAuthTemplate(tmpl)
		defer restore()
		// add args to tmpl here
		vars := map[string]interface{}{}
		mainCtx := context.Background()
		ctx := scan.NewScanContext(mainCtx, contextargs.NewWithInput(mainCtx, d.Input))

		cliVars := map[string]interface{}{}
		if opts.ExecOpts.Options != nil {
			// gets variables passed from cli -v and -env-vars
			cliVars = generators.BuildPayloadFromOptions(opts.ExecOpts.Options)
		}

		for _, v := range d.Variables {
			//  Check if the template has any env variables and expand them
			if strings.HasPrefix(v.Value, "$") {
				env.ExpandWithEnv(&v.Value)
			}
			if strings.Contains(v.Value, "{{") {
				// if variables had value like {{username}}, then replace it with the value from cliVars
				// variables:
				//     - key: username
				//       value: {{username}}
				v.Value = replacer.Replace(v.Value, cliVars)
			}
			vars[v.Key] = v.Value
			ctx.Input.Add(v.Key, v.Value)
		}

		var finalErr error
		ctx.OnResult = func(e *output.InternalWrappedEvent) {
			if e == nil {
				return
			}
			if !e.HasOperatorResult() {
				return
			}
			// dynamic values
			for k, v := range e.OperatorsResult.DynamicValues {
				// Iterate through all the values and choose the
				// largest value as the extracted value
				for _, value := range v {
					oldVal, ok := data[k]
					if !ok || len(value) > len(oldVal.(string)) {
						data[k] = value
					}
				}
			}
			// named extractors
			for k, v := range e.OperatorsResult.Extracts {
				if len(v) > 0 {
					data[k] = v[0]
				}
			}
			// log result of template in result file/screen
			_ = writer.WriteResult(e, opts.ExecOpts.Output, opts.ExecOpts.Progress, opts.ExecOpts.IssuesClient)
		}
		_, execErr := tmpl.Executer.ExecuteWithResults(ctx)
		if execErr != nil {
			finalErr = execErr
		}
		if finalErr == nil && len(data) == 0 {
			finalErr = fmt.Errorf("no extracted values found for template: %s", d.TemplatePath)
		}
		// store extracted result in auth context
		d.Extracted = data
		if finalErr != nil && opts.OnError != nil {
			opts.OnError(finalErr)
		}
		return finalErr
	}
}

// skipSecretFileOnAuthTemplate disables secret-file auth on the login template for
// the duration of the fetch. Login requests that hit the same domain as the
// secret would otherwise ApplyAuth → Fetch and deadlock on sync.Once (#7639).
// Previous SkipSecretFile values are restored so a cached template is unchanged.
func skipSecretFileOnAuthTemplate(tmpl *templates.Template) func() {
	if tmpl == nil {
		return func() {}
	}
	var (
		httpReqs     []*httpprotocol.Request
		headlessReqs []*headlessprotocol.Request
		seenHTTP     = make(map[*httpprotocol.Request]struct{})
		seenHeadless = make(map[*headlessprotocol.Request]struct{})
	)
	addHTTP := func(r *httpprotocol.Request) {
		if r == nil {
			return
		}
		if _, ok := seenHTTP[r]; ok {
			return
		}
		seenHTTP[r] = struct{}{}
		httpReqs = append(httpReqs, r)
	}
	addHeadless := func(r *headlessprotocol.Request) {
		if r == nil {
			return
		}
		if _, ok := seenHeadless[r]; ok {
			return
		}
		seenHeadless[r] = struct{}{}
		headlessReqs = append(headlessReqs, r)
	}
	for _, r := range tmpl.RequestsHTTP {
		addHTTP(r)
	}
	for _, r := range tmpl.RequestsWithHTTP {
		addHTTP(r)
	}
	for _, r := range tmpl.RequestsHeadless {
		addHeadless(r)
	}
	for _, req := range tmpl.RequestsQueue {
		switch r := req.(type) {
		case *httpprotocol.Request:
			addHTTP(r)
		case *headlessprotocol.Request:
			addHeadless(r)
		}
	}
	prevHTTP := make([]bool, len(httpReqs))
	for i, r := range httpReqs {
		prevHTTP[i] = r.SkipSecretFile
		r.SkipSecretFile = true
	}
	prevHeadless := make([]bool, len(headlessReqs))
	for i, r := range headlessReqs {
		prevHeadless[i] = r.SkipSecretFile
		r.SkipSecretFile = true
	}
	return func() {
		for i, r := range httpReqs {
			r.SkipSecretFile = prevHTTP[i]
		}
		for i, r := range headlessReqs {
			r.SkipSecretFile = prevHeadless[i]
		}
	}
}
