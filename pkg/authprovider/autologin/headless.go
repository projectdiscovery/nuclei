package autologin

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/rod"
	"github.com/projectdiscovery/rod/lib/cdp"
	"github.com/projectdiscovery/rod/lib/input"
	"github.com/projectdiscovery/rod/lib/launcher"
	"github.com/projectdiscovery/rod/lib/proto"
	"github.com/projectdiscovery/utils/errkit"
	fileutil "github.com/projectdiscovery/utils/file"
	osutils "github.com/projectdiscovery/utils/os"
)

// LoginHeadless performs a browser-driven auto-login using go-rod. Unlike the
// HTTP engine (Login), it executes JavaScript, so it works on SPA/JS-rendered
// login pages, client-side form construction and multi-step / SSO redirect
// flows that the static HTTP form submitter cannot handle. It navigates to the
// login page in a real (headless) browser, fills the detected credential
// fields, submits, waits for the page to settle and captures the resulting
// session (cookies, plus an optional token from the body or localStorage).
//
// It intentionally drives go-rod directly rather than nuclei's headless engine
// package: that package imports authprovider, and autologin is (transitively)
// imported by authprovider, so depending on it would create an import cycle.
func LoginHeadless(ctx context.Context, cfg Config) (*Session, error) {
	if strings.TrimSpace(cfg.LoginURL) == "" {
		return nil, errkit.New("auto-login(headless): login-url is required")
	}
	loginURL, err := url.Parse(cfg.LoginURL)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login(headless): invalid login-url")
	}

	var tokenRe *regexp.Regexp
	if cfg.TokenRegex != "" {
		if tokenRe, err = regexp.Compile(cfg.TokenRegex); err != nil {
			return nil, errkit.Wrap(err, "auto-login(headless): invalid token-regex")
		}
	}

	timeout := cfg.Timeout
	if timeout == 0 {
		timeout = 45 * time.Second
	}
	settle := cfg.SettleTime
	if settle == 0 {
		settle = 5 * time.Second
	}

	browser, cleanup, err := launchBrowser(cfg)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login(headless): failed to launch browser")
	}
	defer cleanup()

	// Use an incognito context for a clean, isolated cookie jar per login.
	incognito, err := browser.Incognito()
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login(headless): failed to create incognito context")
	}
	defer func() { _ = incognito.Close() }()

	page, err := incognito.Page(proto.TargetCreateTarget{})
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login(headless): failed to open page")
	}
	defer func() { _ = page.Close() }()
	page = page.Context(ctx).Timeout(timeout)

	// Passively observe response headers so a token delivered via a response
	// header (Authorization, X-Auth-Token, ...) during an XHR login is captured,
	// mirroring the HTTP engine. This is observation-only (no request hijacking)
	// to avoid interfering with the login flow. The listener stops when the page
	// is closed (deferred above).
	//
	// Two safeguards keep this from latching onto the wrong token: we only honor
	// responses served by the login origin (a page loads many third-party
	// requests — CDNs, analytics — whose headers must not be mistaken for the
	// app's session token), and we keep the first match (first-party auth
	// responses come early; a later beacon must not clobber the real token).
	var (
		headerTokenMu sync.Mutex
		headerToken   string
	)
	if err := (proto.NetworkEnable{}).Call(page); err == nil {
		go page.EachEvent(func(e *proto.NetworkResponseReceived) {
			if e.Response == nil {
				return
			}
			if !sameLoginOrigin(loginURL, e.Response.URL) {
				return
			}
			hdr := make(http.Header, len(e.Response.Headers))
			for k, v := range e.Response.Headers {
				hdr.Set(k, v.Str())
			}
			if tok := detectHeaderToken(hdr, tokenRe); tok != "" {
				headerTokenMu.Lock()
				if headerToken == "" {
					headerToken = tok
				}
				headerTokenMu.Unlock()
			}
		})()
	}

	// Pause every request of the login page at the request stage: the guard
	// enforces the scan's network policy and blocks a 307/308 replay of the
	// login form submit (which carries the password) to another origin. It
	// must be in place before the first navigation.
	guard, err := guardLoginRequests(page, cfg.AllowCrossOriginAction, cfg.IsHostAllowed)
	if err != nil {
		return nil, errkit.Wrap(err, "auto-login(headless): failed to enable request interception")
	}

	// Apply UA / custom headers before navigating so the login request carries
	// the same identity as the scan.
	if cfg.UserAgent != "" {
		if uaErr := page.SetUserAgent(&proto.NetworkSetUserAgentOverride{UserAgent: cfg.UserAgent}); uaErr != nil {
			return nil, errkit.Wrap(uaErr, "auto-login(headless): failed to set user-agent")
		}
	}
	if len(cfg.CustomHeaders) > 0 {
		pairs := make([]string, 0, len(cfg.CustomHeaders)*2)
		for k, v := range cfg.CustomHeaders {
			pairs = append(pairs, k, v)
		}
		if _, hErr := page.SetExtraHeaders(pairs); hErr != nil {
			return nil, errkit.Wrap(hErr, "auto-login(headless): failed to set custom headers")
		}
	}

	if err := page.Navigate(cfg.LoginURL); err != nil {
		if blocked := guard.policyBlockedURL(); blocked != "" {
			return nil, errkit.Newf("auto-login(headless): login request to %s was blocked by network policy", blocked)
		}
		return nil, errkit.Wrap(err, "auto-login(headless): failed to navigate to login page")
	}
	if err := page.WaitLoad(); err != nil {
		if blocked := guard.policyBlockedURL(); blocked != "" {
			return nil, errkit.Newf("auto-login(headless): login request to %s was blocked by network policy", blocked)
		}
		return nil, errkit.Wrap(err, "auto-login(headless): login page failed to load")
	}
	// Give client-side scripts a chance to render the form.
	_ = rod.Try(func() { page.Timeout(settle).MustWaitStable() })

	if len(cfg.Steps) > 0 {
		// Explicit multi-step flow (username-first / SSO / consent screens).
		if err := runLoginSteps(ctx, page, cfg, settle); err != nil {
			return nil, err
		}
	} else if err := autoFillAndSubmit(ctx, page, cfg, loginURL, settle); err != nil {
		return nil, err
	}

	// Wait for the post-submit navigation / SPA state to settle.
	_ = rod.Try(func() { page.Timeout(settle).MustWaitStable() })
	_ = page.WaitLoad()
	if blocked := guard.blockedURL(); blocked != "" {
		return nil, errkit.Newf("auto-login(headless): refused to replay the login form to a different origin (%s); set allow-cross-origin-action to send the credentials there", blocked)
	}

	session := &Session{}
	if info, ierr := page.Info(); ierr == nil {
		session.FinalURL = info.URL
	}

	// Capture cookies and web storage from the browser for the login + final hosts.
	session.Cookies = capturePageCookies(page, cfg.LoginURL, session.FinalURL)
	session.CookieHeader = renderCookieHeader(session.Cookies)
	session.LocalStorage = readStorage(page, "localStorage")
	session.SessionStorage = readStorage(page, "sessionStorage")

	// Token extraction: search the rendered body and web storage.
	if tokenRe != nil {
		var haystack strings.Builder
		if html, herr := page.HTML(); herr == nil {
			haystack.WriteString(html)
		}
		for _, store := range []map[string]string{session.LocalStorage, session.SessionStorage} {
			for k, v := range store {
				haystack.WriteString("\n")
				haystack.WriteString(k)
				haystack.WriteString("=")
				haystack.WriteString(v)
			}
		}
		if m := tokenRe.FindStringSubmatch(haystack.String()); len(m) > 1 {
			session.Token = m[1]
		}
	}

	// Fallback: many SPAs keep their bearer token in web storage (e.g.
	// localStorage["token"]) rather than a cookie. When no explicit token-regex
	// matched, surface a JWT-shaped value from web storage as the session token
	// so HTTP scan requests carry an Authorization header without the user
	// having to specify a token-regex.
	if session.Token == "" {
		session.Token = detectStorageJWT(session.LocalStorage, session.SessionStorage)
	}

	// Last resort: a token observed in a response header during the login (e.g.
	// an XHR auth call that returned Authorization / X-Auth-Token).
	if session.Token == "" {
		headerTokenMu.Lock()
		session.Token = headerToken
		headerTokenMu.Unlock()
	}

	// Success heuristic: being re-prompted (final page still presents a login
	// form) with no token means the login failed.
	if session.Token == "" {
		if html, herr := page.HTML(); herr == nil {
			var finalParsed *url.URL
			if session.FinalURL != "" {
				finalParsed, _ = url.Parse(session.FinalURL)
			}
			if _, derr := DetectLoginForm(html, finalParsed); derr == nil {
				return nil, errkit.Wrapf(ErrLoginFailed, "still presented a login form at %s", redactURL(session.FinalURL))
			}
		}
	}
	if len(session.Cookies) == 0 && session.Token == "" && len(session.LocalStorage) == 0 && len(session.SessionStorage) == 0 {
		return nil, errkit.Wrapf(ErrLoginFailed, "no cookies, token or web storage captured at %s", redactURL(session.FinalURL))
	}
	return session, nil
}

// loginRequestGuard fails requests rejected by the scan's network policy and
// redirected requests that would replay a request body to another origin. It
// sees every request of the login page at the request stage (CDP Fetch), so it
// also covers the browser's own redirects and subresources.
type loginRequestGuard struct {
	mu               sync.Mutex
	urls             map[proto.FetchRequestID]string
	blocked          string
	blockedPolicy    string
	allowCrossOrigin bool
	isHostAllowed    func(string) bool
}

// guardLoginRequests enables request-stage interception on page. Each paused
// request is first checked against the network policy callback and failed
// when rejected. Unless allowCrossOrigin is set, a redirected request that
// keeps a body (a 307/308 of a POST, such as the login form submit with the
// password) to a different origin than the request that was redirected is
// also failed before it leaves the browser. Interception is only used for the
// auto-login page.
func guardLoginRequests(page *rod.Page, allowCrossOrigin bool, isHostAllowed func(string) bool) (*loginRequestGuard, error) {
	err := proto.FetchEnable{Patterns: []*proto.FetchRequestPattern{{
		URLPattern:   "*",
		RequestStage: proto.FetchRequestStageRequest,
	}}}.Call(page)
	if err != nil {
		return nil, err
	}
	g := &loginRequestGuard{
		urls:             map[proto.FetchRequestID]string{},
		allowCrossOrigin: allowCrossOrigin,
		isHostAllowed:    isHostAllowed,
	}
	go page.EachEvent(func(e *proto.FetchRequestPaused) {
		if e.Request == nil {
			_ = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(page)
			return
		}
		reqURL := e.Request.URL
		g.mu.Lock()
		g.urls[e.RequestID] = reqURL
		from, known := g.urls[e.RedirectedRequestID]
		g.mu.Unlock()
		if g.isHostAllowed != nil && !g.isHostAllowed(reqURL) {
			g.mu.Lock()
			if g.blockedPolicy == "" {
				g.blockedPolicy = redactURL(reqURL)
			}
			g.mu.Unlock()
			gologger.Warning().Msgf("auto-login(headless): blocked %s by network policy", redactURL(reqURL))
			_ = proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}.Call(page)
			return
		}
		if !g.allowCrossOrigin && e.RedirectedRequestID != "" && blockRedirectReplay(e.Request.Method, from, known, reqURL) {
			g.mu.Lock()
			if g.blocked == "" {
				g.blocked = redactURL(reqURL)
			}
			g.mu.Unlock()
			gologger.Warning().Msgf("auto-login(headless): blocked a %s redirect of the login form to a different origin (%s)", e.Request.Method, redactURL(reqURL))
			_ = proto.FetchFailRequest{RequestID: e.RequestID, ErrorReason: proto.NetworkErrorReasonBlockedByClient}.Call(page)
			return
		}
		_ = proto.FetchContinueRequest{RequestID: e.RequestID}.Call(page)
	})()
	return g, nil
}

// blockedURL returns the first blocked redirect target, or "" when nothing was
// blocked.
func (g *loginRequestGuard) blockedURL() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blocked
}

// policyBlockedURL returns the first request blocked by the network policy, or
// "" when nothing was blocked.
func (g *loginRequestGuard) policyBlockedURL() string {
	if g == nil {
		return ""
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.blockedPolicy
}

// blockRedirectReplay decides the headless counterpart of checkLoginRedirect:
// a redirect that turns into GET/HEAD drops the body and is allowed; one that
// keeps another method (307/308) is allowed only to the same origin as the
// request that redirected. An unknown source fails closed.
func blockRedirectReplay(method, from string, known bool, to string) bool {
	if method == http.MethodGet || method == http.MethodHead {
		return false
	}
	if !known {
		return true
	}
	fromURL, err := url.Parse(from)
	if err != nil {
		return true
	}
	toURL, err := url.Parse(to)
	if err != nil {
		return true
	}
	return !sameOrigin(fromURL, toURL)
}

// redactURL returns a URL safe to print in logs and errors: userinfo password
// redacted and query removed, since GET login forms carry credentials there.
func redactURL(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		u.RawQuery = ""
		u.ForceQuery = false
		return u.Redacted()
	}
	return raw
}

// sameLoginOrigin reports whether respURL shares the login page's origin
// (scheme + host[:port]). It is used to ignore third-party (CDN/analytics)
// responses when passively scavenging a session token from response headers.
// An unparsable respURL is treated as not matching (fail closed).
func sameLoginOrigin(loginURL *url.URL, respURL string) bool {
	if loginURL == nil || respURL == "" {
		return false
	}
	u, err := url.Parse(respURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, loginURL.Scheme) && strings.EqualFold(u.Host, loginURL.Host)
}

// jwtValueRe matches a JWT-shaped value (header.payload.signature in base64url).
// It is intentionally not anchored so it also matches tokens wrapped in quotes
// or embedded in a small JSON blob stored in web storage.
var jwtValueRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{4,}`)

// detectStorageJWT returns the first JWT-shaped value found across the supplied
// web storage maps, or "" when none is present. Keys that conventionally hold an
// auth token are inspected first (and otherwise keys are visited in sorted order)
// so the result is deterministic across runs.
func detectStorageJWT(stores ...map[string]string) string {
	preferredKeys := []string{"token", "access_token", "accesstoken", "jwt", "auth_token", "authtoken", "id_token", "idtoken", "bearer"}
	for _, store := range stores {
		if len(store) == 0 {
			continue
		}
		for _, want := range preferredKeys {
			for k, v := range store {
				if strings.EqualFold(k, want) {
					if m := jwtValueRe.FindString(v); m != "" {
						return m
					}
				}
			}
		}
	}
	for _, store := range stores {
		if len(store) == 0 {
			continue
		}
		keys := make([]string, 0, len(store))
		for k := range store {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if m := jwtValueRe.FindString(store[k]); m != "" {
				return m
			}
		}
	}
	return ""
}

// launchBrowser launches (or connects to) a browser and returns it with a
// cleanup func. A system-installed Chrome is preferred when available to avoid
// triggering a managed-browser download.
func launchBrowser(cfg Config) (*rod.Browser, func(), error) {
	if cfg.CDPEndpoint != "" {
		client, err := cdp.StartWithURL(context.Background(), cfg.CDPEndpoint, nil)
		if err != nil {
			return nil, nil, err
		}
		b := rod.New().Client(client)
		if err := b.Connect(); err != nil {
			_ = client.Close()
			return nil, nil, err
		}
		// A connected browser belongs to the user: LoginHeadless/CaptureOnce
		// dispose their own incognito context and cleanup closes only our CDP
		// connection so the browser stays open.
		return b, func() { _ = client.Close() }, nil
	}

	l := launcher.New().
		Set("disable-gpu").
		Set("disable-notifications").
		Set("ignore-certificate-errors").
		Set("ignore-ssl-errors").
		Set("incognito").
		Headless(!cfg.ShowBrowser).
		Leakless(false)
	if osutils.IsLinux() {
		l = l.NoSandbox(true)
	}
	if cfg.Proxy != "" {
		l = l.Proxy(cfg.Proxy)
	}
	// Mirror nuclei's headless engine browser selection: on musl (most likely
	// Alpine) the managed Chromium download cannot run, so a system Chrome is
	// required — as it is when the user forces it. Otherwise prefer a system
	// Chrome when present and fall back to go-rod's managed browser, logging so a
	// one-time download is not surprising in a server/CI context.
	executablePath, _ := os.Executable()
	useMusl, _ := fileutil.UseMusl(executablePath)
	if path, ok := launcher.LookPath(); ok {
		l = l.Bin(path)
	} else if cfg.UseInstalledChrome || useMusl {
		return nil, nil, errkit.New("auto-login(headless): no chrome/chromium binary found (a system install is required here)")
	} else {
		gologger.Info().Msgf("auto-login(headless): no system chrome found, using go-rod managed browser (a one-time download may occur)")
	}

	controlURL, err := l.Launch()
	if err != nil {
		return nil, nil, err
	}
	b := rod.New().ControlURL(controlURL)
	if err := b.Connect(); err != nil {
		l.Kill()
		return nil, nil, err
	}
	return b, func() { _ = b.Close(); l.Kill() }, nil
}

// autoFillAndSubmit runs the default single-shot login: detect the password
// (and username) field, type the credentials and submit.
func autoFillAndSubmit(ctx context.Context, page *rod.Page, cfg Config, loginURL *url.URL, settle time.Duration) error {
	// SPA forms are frequently injected after an async tick, so the password
	// field may not exist immediately after the initial settle. Wait (bounded by
	// settle) for it to appear before detecting, rather than failing outright.
	_ = waitVisible(ctx, page, `input[type="password"]`, settle)

	// Prefer field names detected from the rendered DOM; fall back to type-based
	// selectors for SPA inputs that carry no name attribute.
	// The browser follows redirects, so the form may be served by another
	// origin than LoginURL: resolve it against the page actually loaded, and
	// refuse to type the credentials into a page of another origin.
	pageURL := loginURL
	if info, ierr := page.Info(); ierr == nil {
		u, perr := url.Parse(info.URL)
		if perr != nil {
			return errkit.Wrap(perr, "auto-login(headless): invalid login page url")
		}
		pageURL = u
	}
	if !credentialOriginAllowed(loginURL, pageURL) {
		if !cfg.AllowCrossOriginAction {
			return errkit.Newf("auto-login(headless): login page %s was redirected to a different origin (%s); set allow-cross-origin-action to send the credentials there", loginURL.Redacted(), pageURL.Redacted())
		}
		gologger.Warning().Msgf("auto-login: login page %s was redirected to a different origin (%s) that receives the credentials", loginURL.Redacted(), pageURL.Redacted())
	}

	var detected *LoginForm
	if html, herr := page.HTML(); herr == nil {
		detected, _ = DetectLoginForm(html, pageURL)
	}
	if detected != nil {
		if actionURL, perr := url.Parse(detected.Action); perr == nil && !credentialOriginAllowed(loginURL, actionURL) {
			if !cfg.AllowCrossOriginAction {
				return errkit.Newf("auto-login(headless): login form at %s submits to a different origin (%s); set allow-cross-origin-action to send the credentials there", loginURL.Redacted(), actionURL.Redacted())
			}
			gologger.Warning().Msgf("auto-login: login form at %s submits the credentials to a different origin (%s)", loginURL.Redacted(), actionURL.Redacted())
		}
	}

	passEl := locatePasswordField(page, cfg, detected)
	if passEl == nil {
		return errkit.Wrap(ErrNoLoginForm, "auto-login(headless): no password field found in rendered page")
	}
	if userEl := locateUsernameField(page, cfg, detected); userEl != nil && cfg.Username != "" {
		if err := typeInto(userEl, cfg.Username); err != nil {
			return errkit.Wrap(err, "auto-login(headless): failed to type username")
		}
	}
	if err := typeInto(passEl, cfg.Password); err != nil {
		return errkit.Wrap(err, "auto-login(headless): failed to type password")
	}
	// Let the framework register the typed input and validate the form (which
	// often gates the submit button) before attempting to submit.
	_ = rod.Try(func() { page.Timeout(settle).MustWaitStable() })
	return submitForm(page, passEl, settle)
}

// submitForm submits a login form. It prefers clicking a submit control, but
// frameworks frequently keep that control disabled until the form validates, so
// the click is bounded by the interactable and enabled waits: if the button
// never becomes ready (or the click fails) it falls back to pressing Enter in
// the given field, which reliably triggers native/framework form submission.
func submitForm(page *rod.Page, fallbackField *rod.Element, settle time.Duration) error {
	clickTimeout := settle
	if clickTimeout <= 0 {
		clickTimeout = 5 * time.Second
	}
	if btn := findVisible(page, `button[type="submit"]`, `input[type="submit"]`, `button:not([type])`, `[role="button"]`); btn != nil {
		// Bound the interactable and enabled waits so a permanently-disabled
		// button can't hang the whole login; on failure we fall through to
		// Enter-to-submit. Keep the timeout off the click itself: a click that
		// submits waits for the new page to load, which can outlast settle on a
		// slow machine.
		clickErr := rod.Try(func() {
			btn.Timeout(clickTimeout).MustWaitInteractable().MustWaitEnabled()
		})
		if clickErr == nil {
			clickErr = rod.Try(func() {
				_ = btn.ScrollIntoView()
				btn.MustClick()
			})
		}
		if clickErr == nil {
			return nil
		}
		if fallbackField == nil {
			return errkit.Wrapf(ErrLoginFailed, "auto-login(headless): submit button never became interactable and enabled: %s", clickErr)
		}
		// fall through to Enter-to-submit
	}
	if fallbackField != nil {
		if err := fallbackField.Type(input.Enter); err != nil {
			return errkit.Wrap(err, "auto-login(headless): failed to submit form")
		}
		return nil
	}
	return errkit.Wrap(ErrLoginFailed, "auto-login(headless): no submit control found and no field to submit")
}

// runLoginSteps executes an explicit multi-step login flow.
func runLoginSteps(ctx context.Context, page *rod.Page, cfg Config, settle time.Duration) error {
	for i, step := range cfg.Steps {
		action := strings.ToLower(strings.TrimSpace(step.Action))
		switch action {
		case "navigate":
			if err := page.Navigate(step.Value); err != nil {
				return errkit.Wrapf(err, "login step %d (navigate): failed", i)
			}
			_ = page.WaitLoad()
		case "fill", "input", "type":
			el := findVisible(page, byName(step.Selector), step.Selector)
			if el == nil {
				return errkit.Newf("login step %d (fill): element not found: %s", i, step.Selector)
			}
			if err := typeInto(el, expandCredentials(step.Value, cfg)); err != nil {
				return errkit.Wrapf(err, "login step %d (fill): failed", i)
			}
		case "click":
			el := findVisible(page, step.Selector)
			if el == nil {
				return errkit.Newf("login step %d (click): element not found: %s", i, step.Selector)
			}
			_ = el.ScrollIntoView()
			if err := el.Click(proto.InputMouseButtonLeft, 1); err != nil {
				return errkit.Wrapf(err, "login step %d (click): failed", i)
			}
		case "waitvisible":
			if err := waitVisible(ctx, page, step.Selector, settle); err != nil {
				return errkit.Wrapf(err, "login step %d (waitvisible)", i)
			}
		case "wait":
			d := settle
			if step.Value != "" {
				if pd, perr := time.ParseDuration(step.Value); perr == nil {
					d = pd
				}
			}
			select {
			case <-time.After(d):
			case <-ctx.Done():
				return ctx.Err()
			}
		case "press":
			key, kerr := keyFromName(step.Value)
			if kerr != nil {
				return errkit.Wrapf(kerr, "login step %d (press)", i)
			}
			if step.Selector != "" {
				el := findVisible(page, byName(step.Selector), step.Selector)
				if el == nil {
					return errkit.Newf("login step %d (press): element not found: %s", i, step.Selector)
				}
				if err := el.Type(key); err != nil {
					return errkit.Wrapf(err, "login step %d (press): failed", i)
				}
			} else if err := page.Keyboard.Type(key); err != nil {
				return errkit.Wrapf(err, "login step %d (press): failed", i)
			}
		case "submit":
			if err := submitForm(page, findVisible(page, `input[type="password"]`), settle); err != nil {
				return errkit.Wrapf(err, "login step %d (submit)", i)
			}
		default:
			return errkit.Newf("login step %d: unknown action %q", i, step.Action)
		}
		// Let the page settle between steps so the next selector is present.
		_ = rod.Try(func() { page.Timeout(settle).MustWaitStable() })
	}
	return nil
}

// expandCredentials substitutes the {{username}}/{{password}} placeholders in a
// step value with the configured credentials.
func expandCredentials(value string, cfg Config) string {
	value = strings.ReplaceAll(value, "{{username}}", cfg.Username)
	value = strings.ReplaceAll(value, "{{password}}", cfg.Password)
	return value
}

// keyFromName maps a friendly key name to a go-rod input key.
func keyFromName(name string) (input.Key, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "", "enter", "return":
		return input.Enter, nil
	case "tab":
		return input.Tab, nil
	case "escape", "esc":
		return input.Escape, nil
	case "space":
		return input.Space, nil
	default:
		return 0, errkit.Newf("unsupported key %q (supported: enter, tab, escape, space)", name)
	}
}

// waitVisible polls until the selector becomes visible or the timeout elapses.
func waitVisible(ctx context.Context, page *rod.Page, selector string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if findVisible(page, selector) != nil {
			return nil
		}
		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return errkit.Newf("timeout waiting for element to become visible: %s", selector)
}

// locatePasswordField finds the password input, honoring an explicit override
// (treated as a field name first, then as a raw CSS selector), then the
// detected name, then a generic selector.
func locatePasswordField(page *rod.Page, cfg Config, detected *LoginForm) *rod.Element {
	if cfg.PasswordField != "" {
		if el := findVisible(page, byName(cfg.PasswordField), cfg.PasswordField); el != nil {
			return el
		}
	}
	if detected != nil && detected.PasswordField != "" {
		if el := findVisible(page, byName(detected.PasswordField)); el != nil {
			return el
		}
	}
	return findVisible(page, `input[type="password"]`)
}

// locateUsernameField finds the username/identifier input using the same
// override/detected/heuristic precedence as the password field.
func locateUsernameField(page *rod.Page, cfg Config, detected *LoginForm) *rod.Element {
	if cfg.UsernameField != "" {
		if el := findVisible(page, byName(cfg.UsernameField), cfg.UsernameField); el != nil {
			return el
		}
	}
	if detected != nil && detected.UsernameField != "" {
		if el := findVisible(page, byName(detected.UsernameField)); el != nil {
			return el
		}
	}
	return findVisible(page,
		`input[type="email"]`,
		`input[autocomplete="username"]`,
		`input[name*="user" i]`,
		`input[name*="email" i]`,
		`input[name*="login" i]`,
		`input[type="text"]`,
	)
}

// byName builds a CSS attribute selector matching an input by its name.
func byName(name string) string {
	return fmt.Sprintf(`input[name=%q]`, name)
}

// findVisible returns the first visible element matching any of the selectors
// in priority order, or nil if none match.
func findVisible(page *rod.Page, selectors ...string) *rod.Element {
	for _, sel := range selectors {
		els, err := queryElements(page, sel)
		if err != nil {
			continue
		}
		for _, el := range els {
			if vis, verr := el.Visible(); verr == nil && vis {
				return el
			}
		}
	}
	return nil
}

// queryElements resolves a selector that may be CSS (default) or XPath. XPath
// selectors are prefixed with "xpath=" (emitted by the recording importer) or
// written as a raw "//"/"(//" expression. This lets recorded login flows, whose
// most stable selector is often an XPath, replay reliably.
func queryElements(page *rod.Page, sel string) (rod.Elements, error) {
	switch {
	case strings.HasPrefix(sel, "xpath="):
		return page.ElementsX(strings.TrimPrefix(sel, "xpath="))
	case strings.HasPrefix(sel, "//"), strings.HasPrefix(sel, "(//"):
		return page.ElementsX(sel)
	default:
		return page.Elements(sel)
	}
}

// typeInto focuses the element, clears any existing value and types the text so
// that JS frameworks observing input events (e.g. React controlled inputs) pick
// up the change.
func typeInto(el *rod.Element, text string) error {
	_ = el.ScrollIntoView()
	if err := el.Focus(); err != nil {
		return err
	}
	// Clear any pre-filled value by selecting all then overwriting.
	_ = el.SelectAllText()
	return el.Input(text)
}

// capturePageCookies pulls cookies the browser holds for the given URLs and
// converts them to net/http cookies, de-duplicated by name+domain+path.
func capturePageCookies(page *rod.Page, urls ...string) []*http.Cookie {
	filtered := urls[:0]
	for _, u := range urls {
		if u != "" {
			filtered = append(filtered, u)
		}
	}
	cookies, err := page.Cookies(filtered)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []*http.Cookie
	for _, c := range cookies {
		if c == nil {
			continue
		}
		key := c.Name + "\x00" + c.Domain + "\x00" + c.Path
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, &http.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, HttpOnly: c.HTTPOnly, Secure: c.Secure})
	}
	return out
}

// readStorage returns the given web storage area (localStorage/sessionStorage)
// as a map, or nil on failure.
func readStorage(page *rod.Page, area string) map[string]string {
	obj, err := page.Eval(fmt.Sprintf(`() => JSON.stringify(window.%s)`, area))
	if err != nil || obj == nil {
		return nil
	}
	raw := obj.Value.Str()
	if raw == "" {
		return nil
	}
	out := map[string]string{}
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil
	}
	if len(out) == 0 {
		return nil
	}
	return out
}
