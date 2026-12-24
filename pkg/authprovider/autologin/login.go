package autologin

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/utils/errkit"
	"golang.org/x/net/proxy"
)

// maxBodyRead caps how much of the login/landing page we read into memory for
// form detection and success checks.
const maxBodyRead = 4 << 20 // 4MB

var (
	// ErrLoginFailed is returned when the login flow completed but produced no
	// usable session (no cookies, no token) — typically wrong credentials.
	ErrLoginFailed = errkit.New("auto-login produced no session (check credentials)")
)

// Config describes a single auto-login attempt.
type Config struct {
	// LoginURL is the page that serves the login form (required).
	LoginURL string
	// Username / Password are the credentials to submit. Username may be empty
	// for password-only forms.
	Username string
	Password string

	// The following are optional overrides for cases where auto-detection would
	// guess wrong.

	// UsernameField forces the form field name that receives the username.
	UsernameField string
	// PasswordField forces the form field name that receives the password.
	PasswordField string
	// ExtraFields are additional form values submitted verbatim; they override
	// any detected field of the same name (e.g. a fixed TOTP or tenant id).
	ExtraFields map[string]string
	// AllowCrossOriginAction lets the HTTP and headless engines submit the
	// credentials to a form action on a different origin than LoginURL (e.g. an
	// SSO provider).
	// By default such a form is refused: the login page belongs to a scan
	// target and could send the credentials anywhere.
	AllowCrossOriginAction bool
	// TokenRegex, when set, is applied to the final response body (and, for the
	// HTTP engine, response headers) to extract a bearer/session token (first
	// capture group). This enables token-based logins that return the token in
	// the response body rather than a cookie. For headless logins it is also
	// matched against window.localStorage.
	TokenRegex string
	// Timeout bounds the whole login flow. Defaults to 30s when zero.
	Timeout time.Duration

	// The following fields apply only to the headless engine (LoginHeadless).

	// Headless drives a real browser (go-rod) instead of the HTTP engine,
	// enabling JS-rendered / SPA / multi-step login pages.
	Headless bool
	// ShowBrowser runs the browser headful (useful for debugging).
	ShowBrowser bool
	// UseInstalledChrome forces using a system-installed Chrome binary.
	UseInstalledChrome bool
	// Proxy routes browser traffic through the given proxy URL.
	Proxy string
	// CDPEndpoint connects to an existing browser over the Chrome DevTools
	// Protocol instead of launching one.
	CDPEndpoint string
	// UserAgent overrides the browser's User-Agent for the login navigation.
	UserAgent string
	// CustomHeaders are extra headers sent with the headless login requests
	// (e.g. global -H headers from the scan).
	CustomHeaders map[string]string
	// IsHostAllowed, when set, is consulted for every request the headless
	// login browser makes (navigation, redirects, scripts, XHR). A request to a
	// host it rejects is failed before it leaves the browser, so the login
	// browser follows the scan's network policy (-lna, excluded hosts).
	IsHostAllowed func(rawURL string) bool
	// SettleTime is how long to wait for the post-submit navigation / SPA to
	// settle before capturing the session. Defaults to 5s.
	SettleTime time.Duration
	// Steps, when non-empty, drives an explicit multi-step headless login
	// (e.g. username-first / SSO consent flows) instead of the single-shot
	// auto-detect-and-submit path. Ignored by the HTTP engine.
	Steps []LoginStep
}

// LoginStep is a single action in an explicit multi-step headless login flow.
// In Value, the placeholders {{username}} and {{password}} are substituted with
// the configured credentials so secrets stay out of the step list.
type LoginStep struct {
	// Action is one of: navigate, fill, click, waitvisible, wait, press, submit.
	Action string `json:"action" yaml:"action"`
	// Selector is a CSS selector (or, for fill/press, an input name) the action
	// targets. Unused by navigate/wait.
	Selector string `json:"selector" yaml:"selector"`
	// Value is the action argument: a URL (navigate), text to type (fill), a key
	// name such as "enter"/"tab" (press) or a duration like "2s" (wait).
	Value string `json:"value" yaml:"value"`
}

// Session is the captured result of a successful auto-login.
type Session struct {
	// Cookies are the session cookies captured after login (name/value only).
	Cookies []*http.Cookie
	// CookieHeader is the cookies rendered as a single "k=v; k2=v2" header value.
	CookieHeader string
	// Token is a token extracted via Config.TokenRegex, if any.
	Token string
	// LocalStorage / SessionStorage hold the browser storage captured after a
	// headless login (always empty for the HTTP engine). They let token-based
	// SPAs surface their session even when it lives in web storage.
	LocalStorage   map[string]string
	SessionStorage map[string]string
	// FinalURL / FinalStatus describe where the login flow landed.
	FinalURL    string
	FinalStatus int
}

// Login performs a form-based auto-login: it fetches the login page, detects the
// login form, submits the supplied credentials (carrying any hidden CSRF tokens
// and the cookie jar), follows redirects and captures the resulting session.
//
// base is an optional template client whose Transport is reused (for proxy/TLS
// settings); its cookie jar and redirect policy are intentionally NOT reused so
// the login runs with a clean, dedicated jar. Pass nil to use defaults.
func Login(ctx context.Context, base *http.Client, cfg Config) (*Session, error) {
	if strings.TrimSpace(cfg.LoginURL) == "" {
		return nil, errkit.New("auto-login: login-url is required")
	}
	loginURL, err := url.Parse(cfg.LoginURL)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login: invalid login-url")
	}

	var tokenRe *regexp.Regexp
	if cfg.TokenRegex != "" {
		tokenRe, err = regexp.Compile(cfg.TokenRegex)
		if err != nil {
			return nil, errkit.Wrap(err, "auto-login: invalid token-regex")
		}
	}

	jar, err := cookiejar.New(nil)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login: failed to create cookie jar")
	}
	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	client := &http.Client{Jar: jar, Timeout: timeout, CheckRedirect: checkLoginRedirect(cfg.AllowCrossOriginAction)}
	switch {
	case base != nil && base.Transport != nil:
		// Reuse the template client's transport (proxy/TLS) when provided.
		client.Transport = base.Transport
	case cfg.Proxy != "":
		// Otherwise honor an explicitly configured proxy so a proxied scan does
		// not bypass the proxy during HTTP auto-login.
		tr, perr := proxyTransport(cfg.Proxy)
		if perr != nil {
			return nil, perr
		}
		client.Transport = tr
	}

	// 1. Fetch the login page (this also seeds the jar with any pre-login CSRF
	//    cookie the server sets). The form action must resolve against the page
	//    the redirects ended on, not LoginURL: an http->https redirect would
	//    otherwise resolve a relative action back to the plain-http origin.
	pageBody, finalLoginURLStr, _, _, err := doRequestFull(ctx, client, http.MethodGet, loginURL.String(), "", "")
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login: failed to fetch login page")
	}
	loginPageURL := loginURL
	if parsed, perr := url.Parse(finalLoginURLStr); perr == nil && parsed.IsAbs() {
		loginPageURL = parsed
	}

	// 2. Detect the login form.
	form, err := DetectLoginForm(pageBody, loginPageURL)
	if err != nil {
		return nil, err
	}
	if actionURL, perr := url.Parse(form.Action); perr == nil && !credentialOriginAllowed(loginURL, actionURL) {
		if !cfg.AllowCrossOriginAction {
			return nil, errkit.Newf("auto-login: login form at %s submits to a different origin (%s); set allow-cross-origin-action to send the credentials there", loginURL.Redacted(), actionURL.Redacted())
		}
		gologger.Warning().Msgf("auto-login: login form at %s submits the credentials to a different origin (%s)", loginURL.Redacted(), actionURL.Redacted())
	}

	// 3. Build the submission values: detected hidden/default fields first, then
	//    the credentials, then caller overrides.
	values := url.Values{}
	for k, v := range form.Fields {
		values.Set(k, v)
	}
	userField := form.UsernameField
	if cfg.UsernameField != "" {
		userField = cfg.UsernameField
	}
	passField := form.PasswordField
	if cfg.PasswordField != "" {
		passField = cfg.PasswordField
	}
	if userField != "" {
		values.Set(userField, cfg.Username)
	}
	values.Set(passField, cfg.Password)
	for k, v := range cfg.ExtraFields {
		values.Set(k, v)
	}

	// 4. Submit the form.
	var finalBody, finalURLStr string
	var finalStatus int
	var finalHeaders http.Header
	if form.Method == http.MethodGet {
		// A GET login places the password in the query string, where it can leak
		// into server/proxy logs and browser history. We still honor it (some
		// apps genuinely use GET), but warn so the operator is aware.
		if cfg.Password != "" {
			gologger.Warning().Msgf("auto-login: login form at %s uses GET; credentials will be sent in the URL query string", form.Action)
		}
		actionURL, perr := url.Parse(form.Action)
		if perr != nil {
			return nil, errkit.Wrap(perr, "auto-login: invalid form action")
		}
		q := actionURL.Query()
		for k, vs := range values {
			for _, v := range vs {
				q.Set(k, v)
			}
		}
		actionURL.RawQuery = q.Encode()
		finalBody, finalURLStr, finalStatus, finalHeaders, err = doRequestFull(ctx, client, http.MethodGet, actionURL.String(), "", "")
		if err != nil {
			// *url.Error includes the full request URL, which carries the GET
			// form credentials; keep only the underlying cause so the password
			// does not end up in logs.
			var urlErr *url.Error
			if errors.As(err, &urlErr) {
				err = urlErr.Err
			}
		}
	} else {
		finalBody, finalURLStr, finalStatus, finalHeaders, err = doRequestFull(ctx, client, form.Method, form.Action, "application/x-www-form-urlencoded", values.Encode())
	}
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login: failed to submit login form")
	}

	// 5. Capture the session from the jar across the login/action/final hosts.
	session := &Session{FinalURL: finalURLStr, FinalStatus: finalStatus}
	session.Cookies = collectCookies(jar, loginURL, form.Action, finalURLStr)
	session.CookieHeader = renderCookieHeader(session.Cookies)

	// Token extraction: the configured regex against the body first, then the
	// response headers (regex + well-known auth headers). Many token-based APIs
	// return the session token in a header (Authorization, X-Auth-Token, ...)
	// rather than the body or a cookie.
	if tokenRe != nil {
		if m := tokenRe.FindStringSubmatch(finalBody); len(m) > 1 {
			session.Token = m[1]
		}
	}
	if session.Token == "" {
		session.Token = detectHeaderToken(finalHeaders, tokenRe)
	}

	// 6. Decide success.
	//
	// Auth failure statuses with a pre-login CSRF cookie must not count as a
	// successful session — reject 401/403 before treating cookies as material.
	if finalStatus == http.StatusUnauthorized || finalStatus == http.StatusForbidden {
		return nil, errkit.Wrapf(ErrLoginFailed, "final status %d at %s", finalStatus, redactURL(finalURLStr))
	}

	// "Captured a cookie" is NOT a sufficient signal: servers commonly set a
	// pre-login CSRF cookie on the GET that survives a failed POST. The strongest
	// generic failure signal is being re-prompted — i.e. the page we land on
	// after submitting still presents a login form (a password field). When that
	// happens and we did not extract a token, the login failed (e.g. wrong
	// credentials). NOTE: this can misfire on apps that render a login form on
	// every page even when authenticated; such cases can use TokenRegex or field
	// overrides to disambiguate.
	if session.Token == "" {
		var finalURLParsed *url.URL
		if u, perr := url.Parse(finalURLStr); perr == nil {
			finalURLParsed = u
		}
		if _, derr := DetectLoginForm(finalBody, finalURLParsed); derr == nil {
			return nil, errkit.Wrapf(ErrLoginFailed, "still presented a login form (final status %d at %s)", finalStatus, redactURL(finalURLStr))
		}
	}

	// A session must ultimately carry at least one cookie or an extracted token.
	if len(session.Cookies) == 0 && session.Token == "" {
		return nil, errkit.Wrapf(ErrLoginFailed, "final status %d at %s", finalStatus, redactURL(finalURLStr))
	}
	return session, nil
}

// proxyTransport builds an http.Transport that routes through the given proxy.
// It supports http/https proxies (via CONNECT) and socks5/socks5h proxies.
func proxyTransport(rawProxy string) (*http.Transport, error) {
	u, err := url.Parse(rawProxy)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login: invalid proxy url")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return &http.Transport{Proxy: http.ProxyURL(u)}, nil
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			password, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: password}
		}
		dialer, derr := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
		if derr != nil {
			return nil, errkit.Wrap(derr, "auto-login: invalid socks5 proxy")
		}
		tr := &http.Transport{}
		if ctxDialer, ok := dialer.(proxy.ContextDialer); ok {
			tr.DialContext = ctxDialer.DialContext
		} else {
			tr.DialContext = func(_ context.Context, network, addr string) (net.Conn, error) {
				return dialer.Dial(network, addr)
			}
		}
		return tr, nil
	default:
		return nil, errkit.Newf("auto-login: unsupported proxy scheme %q", u.Scheme)
	}
}

// collectCookies gathers cookies the jar holds for the login/action/final URLs.
// Cookies with Domain/Path are de-duplicated by name+domain+path. Jar cookies
// that lack scope metadata are de-duplicated by name, with later URLs winning so
// a post-login session cookie replaces a same-name pre-login CSRF cookie.
func collectCookies(jar http.CookieJar, loginURL *url.URL, action, final string) []*http.Cookie {
	urls := []*url.URL{loginURL}
	if u, err := url.Parse(action); err == nil {
		urls = append(urls, u)
	}
	if u, err := url.Parse(final); err == nil {
		urls = append(urls, u)
	}
	seen := map[string]int{}
	var out []*http.Cookie
	for _, u := range urls {
		if u == nil {
			continue
		}
		for _, c := range jar.Cookies(u) {
			key := cookieDedupeKey(c)
			if idx, ok := seen[key]; ok {
				out[idx] = c
				continue
			}
			seen[key] = len(out)
			out = append(out, c)
		}
	}
	return out
}

func cookieDedupeKey(c *http.Cookie) string {
	if c.Domain == "" && c.Path == "" {
		return c.Name
	}
	return c.Name + "\x00" + c.Domain + "\x00" + c.Path
}

// renderCookieHeader renders cookies as a single Cookie header value.
func renderCookieHeader(cookies []*http.Cookie) string {
	parts := make([]string, 0, len(cookies))
	for _, c := range cookies {
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// checkLoginRedirect keeps the default limit of 10 redirects and refuses a
// 307/308 redirect that would replay the submitted form body (with the
// password) to another origin. Without it a login endpoint could bounce the
// credentials anywhere, which the form action origin check alone cannot stop.
func checkLoginRedirect(allowCrossOrigin bool) func(*http.Request, []*http.Request) error {
	return func(req *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return errkit.New("auto-login: stopped after 10 redirects")
		}
		if allowCrossOrigin || req.Method == http.MethodGet || req.Method == http.MethodHead {
			return nil
		}
		if !sameOrigin(via[len(via)-1].URL, req.URL) {
			return errkit.Newf("auto-login: refusing to replay the login form to a different origin (%s); set allow-cross-origin-action to send the credentials there", req.URL.Redacted())
		}
		return nil
	}
}

// sameOrigin reports whether a and b share scheme, host and port, with the
// default port of the scheme applied when one is missing.
func sameOrigin(a, b *url.URL) bool {
	if a == nil || b == nil {
		return false
	}
	return strings.EqualFold(a.Scheme, b.Scheme) &&
		strings.EqualFold(a.Hostname(), b.Hostname()) &&
		originPort(a) == originPort(b)
}

// credentialOriginAllowed reports whether credentials for a login page at
// loginURL may be sent to target without allow-cross-origin-action: target is
// on the same origin, or is the https upgrade of an http login page on the
// same host and default ports.
func credentialOriginAllowed(loginURL, target *url.URL) bool {
	if sameOrigin(loginURL, target) {
		return true
	}
	if loginURL == nil || target == nil {
		return false
	}
	return strings.EqualFold(loginURL.Scheme, "http") && strings.EqualFold(target.Scheme, "https") &&
		strings.EqualFold(loginURL.Hostname(), target.Hostname()) &&
		originPort(loginURL) == "80" && originPort(target) == "443"
}

func originPort(u *url.URL) string {
	if port := u.Port(); port != "" {
		return port
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return "443"
	case "http":
		return "80"
	}
	return ""
}

// doRequestFull issues a request and returns the (capped) body, the final URL
// after redirects, the final status code and the final response headers.
func doRequestFull(ctx context.Context, client *http.Client, method, rawURL, contentType, body string) (string, string, int, http.Header, error) {
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, reader)
	if err != nil {
		return "", "", 0, nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", "", 0, nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyRead))
	if err != nil {
		return "", "", 0, nil, err
	}
	finalURL := rawURL
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	return string(data), finalURL, resp.StatusCode, resp.Header, nil
}

// tokenHeaderNames are response headers commonly used to deliver a session /
// bearer token, checked in priority order.
var tokenHeaderNames = []string{
	"Authorization",
	"X-Auth-Token",
	"X-Access-Token",
	"Access-Token",
	"X-Subject-Token",
	"X-Session-Token",
	"X-Api-Token",
}

// detectHeaderToken extracts a session/bearer token from response headers. A
// configured token-regex is tried first (so a custom header can be targeted),
// then the well-known token headers in priority order. A leading "Bearer "
// scheme is stripped from the value.
func detectHeaderToken(h http.Header, tokenRe *regexp.Regexp) string {
	if len(h) == 0 {
		return ""
	}
	if tokenRe != nil {
		names := make([]string, 0, len(h))
		for name := range h {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			for _, v := range h[name] {
				if m := tokenRe.FindStringSubmatch(v); len(m) > 1 {
					return m[1]
				}
			}
		}
	}
	for _, name := range tokenHeaderNames {
		v := strings.TrimSpace(h.Get(name))
		if v == "" {
			continue
		}
		// Strip a leading auth scheme (e.g. "Bearer <token>").
		if i := strings.IndexByte(v, ' '); i > 0 && strings.EqualFold(v[:i], "bearer") {
			v = strings.TrimSpace(v[i+1:])
		}
		if v != "" {
			return v
		}
	}
	return ""
}
