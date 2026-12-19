package authx

import (
	"bytes"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/replacer"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/json"
	"github.com/projectdiscovery/utils/errkit"
	sliceutil "github.com/projectdiscovery/utils/slice"
)

type LazyFetchSecret func(d *Dynamic) error

// fetchState holds the session state for a dynamic secret and makes it safe
// for concurrent use. It is stored as a pointer in Dynamic so that value copies
// (e.g. the one held inside DynamicAuthStrategy) share the same session.
//
// Unlike a plain sync.Once, this state machine supports re-authentication: the
// login flow can be re-run when the session goes stale (explicitly marked,
// detected from a response status, or after a configured refresh interval).
//
// Locking contract:
//   - Fetch/Refresh take the write lock while (re)running the login callback.
//   - The dynamic apply path (ApplyStrategies) holds the read lock while reading
//     the rendered secret, so request-time reads never race a concurrent re-auth.
type fetchState struct {
	mu        sync.RWMutex
	fetched   bool      // whether the login callback has completed at least once
	attempted bool      // whether the login callback has run, even if it failed
	stale     bool      // whether the session must be re-authenticated on next fetch
	fetchedAt time.Time // time of the last successful/attempted fetch
	err       error     // error from the most recent fetch attempt
	// generation increments on every successful login so a late 401 from an
	// older session can be ignored after a concurrent re-authentication.
	generation uint64
	// webStorageLocal/webStorageSession hold browser web storage captured by a
	// headless auto-login, to be replayed into headless scan pages. Stored here
	// (on the shared fetchState pointer) so all Dynamic value-copies and a
	// re-authentication observe the same, freshly-captured storage.
	webStorageLocal   map[string]string
	webStorageSession map[string]string
	// autoLoginSecrets holds extra applied secrets derived from an auto-login
	// session (e.g. a bearer token captured alongside a session cookie). They
	// live on the shared fetchState rather than the per-copy Dynamic.Secrets
	// slice so every domain-scoped value-copy applies the same captured session.
	autoLoginSecrets []*Secret
	// owner is the goroutine running the fetch callback. Nested Fetch/GetStrategies
	// on that goroutine must not wait on the write lock (it would deadlock).
	owner atomic.Int64
	// answered is set once a response that is not a reauth status code is seen
	// for the current session. It is reset on every successful login.
	answered atomic.Bool
	// statusReauths counts consecutive status-triggered re-authentications whose
	// session never got a response other than a reauth status code. Past
	// maxStatusReauths the session is kept, so an app that rejects every
	// request does not get one login per request (account lockout, WAF).
	statusReauths int
	// reauthCapLogged is set once the cap warning was printed for the current
	// streak, so it is printed once and not on every response.
	reauthCapLogged bool
}

// maxStatusReauths caps consecutive re-authentications triggered by reauth
// status codes when the fresh session still gets only reauth status codes.
const maxStatusReauths = 2

var (
	_ json.Unmarshaler = &Dynamic{}
)

// Dynamic is a struct for dynamic secret or credential
// these are high level secrets that take action to generate the actual secret
// ex: username and password are dynamic secrets, the actual secret is the token obtained
// after authenticating with the username and password
type Dynamic struct {
	*Secret      `yaml:",inline"`       // this is a static secret that will be generated after the dynamic secret is resolved
	Secrets      []*Secret              `yaml:"secrets"`
	TemplatePath string                 `json:"template" yaml:"template"`
	Variables    []KV                   `json:"variables" yaml:"variables"`
	Input        string                 `json:"input" yaml:"input"` // (optional) target for the dynamic secret
	Extracted    map[string]interface{} `json:"-" yaml:"-"`         // extracted values from the dynamic secret

	// AutoLogin, when set, replaces the template-based login (TemplatePath) with
	// a turnkey form-based auto-login: nuclei fetches the login page, detects the
	// form and submits the supplied credentials, capturing the session
	// automatically. It is mutually exclusive with TemplatePath.
	AutoLogin *AutoLoginConfig `json:"auto-login" yaml:"auto-login"`

	// RefreshInterval, when set (e.g. "15m"), causes the session to be
	// re-authenticated automatically once the rendered secret is older than the
	// interval. When empty/zero the session is fetched once and never expires by time.
	RefreshInterval string `json:"refresh-interval" yaml:"refresh-interval"`
	// ReauthStatusCodes is the set of HTTP response status codes that indicate
	// the session has expired (e.g. [401, 403]). When a matching response is
	// observed, the session is marked stale and re-authenticated before the next
	// request. When empty, response-triggered re-authentication is disabled.
	ReauthStatusCodes []int `json:"reauth-status-codes" yaml:"reauth-status-codes"`

	fetchCallback LazyFetchSecret `json:"-" yaml:"-"`
	// fetchState is shared across value-copies of Dynamic (e.g., inside DynamicAuthStrategy).
	// It must be initialized via Validate() before calling Fetch().
	fetchState *fetchState `json:"-" yaml:"-"`
	// refreshInterval is the parsed form of RefreshInterval.
	refreshInterval time.Duration `json:"-" yaml:"-"`
	// autoLoginClient is an optional template HTTP client (proxy/TLS) reused for
	// auto-login requests. nil means use the autologin engine's defaults.
	autoLoginClient *http.Client `json:"-" yaml:"-"`
	// origSecret/origSecrets hold pristine copies of the secret templates (with
	// their {{var}} placeholders intact) captured before the first fetch. They are
	// used to re-render the secret on each re-authentication, since substitution
	// is destructive (placeholders are replaced with concrete values in place).
	origSecret  *Secret   `json:"-" yaml:"-"`
	origSecrets []*Secret `json:"-" yaml:"-"`
}

// GetDomainAndDomainRegex returns the union of domains and domain regexes
// across all secrets belonging to this dynamic entry.
//
// Deprecated: Merging domains across child secrets loses per-secret scoping.
// Inspect each secret's Domains and DomainsRegex individually and pair it with
// DynamicAuthStrategy{Dynamic: ..., Secret: secret} instead.
func (d *Dynamic) GetDomainAndDomainRegex() ([]string, []string) {
	var domains []string
	var domainRegex []string
	for _, secret := range d.Secrets {
		domains = append(domains, secret.Domains...)
		domainRegex = append(domainRegex, secret.DomainsRegex...)
	}
	if d.Secret != nil {
		domains = append(domains, d.Domains...)
		domainRegex = append(domainRegex, d.DomainsRegex...)
	}
	uniqueDomains := sliceutil.Dedupe(domains)
	uniqueDomainRegex := sliceutil.Dedupe(domainRegex)
	return uniqueDomains, uniqueDomainRegex
}

func (d *Dynamic) UnmarshalJSON(data []byte) error {
	if d == nil {
		return errkit.New("cannot unmarshal into nil Dynamic struct")
	}

	// Use an alias type (auxiliary) to avoid a recursive call in this method.
	type Alias Dynamic

	// If d.Secret was nil, json.Unmarshal will allocate a new Secret object
	// and populate it from the top level JSON fields.
	if err := json.Unmarshal(data, (*Alias)(d)); err != nil {
		return err
	}

	return nil
}

// Validate validates the dynamic secret
func (d *Dynamic) Validate() error {
	// NOTE: Validate() must not be called concurrently with Fetch()/GetStrategies().
	// Re-validating resets fetch state and allows re-fetching.
	d.fetchState = &fetchState{}
	d.refreshInterval = 0

	// Auto-login is a template-free alternative to TemplatePath. When set, it is
	// validated on its own and the template/variables requirements do not apply;
	// domains (used for scoping the captured session) are still required.
	if d.AutoLogin != nil {
		if d.TemplatePath != "" {
			return errkit.New("auto-login and template are mutually exclusive for dynamic secret")
		}
		if err := d.AutoLogin.Validate(); err != nil {
			return err
		}
		domains, domainsRegex := d.GetDomainAndDomainRegex()
		if len(domains) == 0 && len(domainsRegex) == 0 {
			return errkit.New("domains or domains-regex are required for auto-login dynamic secret")
		}
		if err := d.parseRefreshInterval(); err != nil {
			return err
		}
		// The applied secret is built from the captured session at fetch time, so
		// skip the (pre-fetch) Secret.Validate which would reject the still-empty
		// cookies/token. We only need its domains, captured above.
		if d.Secret != nil {
			d.skipCookieParse = true
		}
		return nil
	}

	if d.TemplatePath == "" {
		return errkit.New(" template-path is required for dynamic secret")
	}
	if len(d.Variables) == 0 {
		return errkit.New("variables are required for dynamic secret")
	}
	if err := d.parseRefreshInterval(); err != nil {
		return err
	}

	if d.Secret != nil {
		d.skipCookieParse = true // skip cookie parsing in dynamic secrets during validation
		if err := d.Secret.Validate(); err != nil {
			return err
		}
	}
	for _, secret := range d.Secrets {
		secret.skipCookieParse = true
		if err := secret.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// parseRefreshInterval parses RefreshInterval into refreshInterval.
func (d *Dynamic) parseRefreshInterval() error {
	if d.RefreshInterval == "" {
		return nil
	}
	dur, err := time.ParseDuration(d.RefreshInterval)
	if err != nil {
		return errkit.Newf("invalid refresh-interval %q for dynamic secret: %s", d.RefreshInterval, err)
	}
	if dur < 0 {
		return errkit.New("refresh-interval cannot be negative for dynamic secret")
	}
	d.refreshInterval = dur
	return nil
}

// SetLazyFetchCallback sets the lazy fetch callback for the dynamic secret.
//
// The provided callback is responsible for running the login flow and populating
// d.Extracted. The wrapper here renders the secret templates with the freshly
// extracted values. It snapshots the pristine secret templates on first use so
// that re-authentication can re-render them with new values (template
// substitution is destructive and would otherwise consume the placeholders).
func (d *Dynamic) SetLazyFetchCallback(callback LazyFetchSecret) {
	d.snapshotTemplates()
	d.fetchCallback = func(d *Dynamic) error {
		err := callback(d)
		if err != nil {
			return err
		}
		if len(d.Extracted) == 0 {
			return fmt.Errorf("no extracted values found for dynamic secret")
		}

		if d.Secret != nil {
			restoreSecretTemplate(d.Secret, d.origSecret)
			if err := d.applyValuesToSecret(d.Secret); err != nil {
				return err
			}
		}

		for i, secret := range d.Secrets {
			if i < len(d.origSecrets) {
				restoreSecretTemplate(secret, d.origSecrets[i])
			}
			if err := d.applyValuesToSecret(secret); err != nil {
				return err
			}
		}
		return nil
	}
}

// snapshotTemplates captures pristine copies of the secret templates (with their
// {{var}} placeholders intact) so they can be re-rendered on re-authentication.
func (d *Dynamic) snapshotTemplates() {
	if d.Secret != nil {
		d.origSecret = cloneSecretTemplate(d.Secret)
	}
	if len(d.Secrets) > 0 {
		d.origSecrets = make([]*Secret, len(d.Secrets))
		for i, secret := range d.Secrets {
			d.origSecrets[i] = cloneSecretTemplate(secret)
		}
	}
}

// cloneSecretTemplate deep-copies the templated fields of a secret so the
// original placeholders survive destructive in-place substitution.
func cloneSecretTemplate(s *Secret) *Secret {
	if s == nil {
		return nil
	}
	clone := *s
	clone.Headers = append([]KV(nil), s.Headers...)
	clone.Cookies = append([]Cookie(nil), s.Cookies...)
	clone.Params = append([]KV(nil), s.Params...)
	return &clone
}

// restoreSecretTemplate resets the templated fields of live back to the pristine
// template captured in snap, so the next substitution starts from placeholders.
func restoreSecretTemplate(live, snap *Secret) {
	if live == nil || snap == nil {
		return
	}
	live.Headers = append([]KV(nil), snap.Headers...)
	live.Cookies = append([]Cookie(nil), snap.Cookies...)
	live.Params = append([]KV(nil), snap.Params...)
	live.Username = snap.Username
	live.Password = snap.Password
	live.Token = snap.Token
}

func (d *Dynamic) applyValuesToSecret(secret *Secret) error {
	// evaluate headers
	for i, header := range secret.Headers {
		if strings.Contains(header.Value, "{{") {
			header.Value = replacer.Replace(header.Value, d.Extracted)
		}
		if strings.Contains(header.Key, "{{") {
			header.Key = replacer.Replace(header.Key, d.Extracted)
		}
		secret.Headers[i] = header
	}

	// evaluate cookies
	for i, cookie := range secret.Cookies {
		if strings.Contains(cookie.Value, "{{") {
			cookie.Value = replacer.Replace(cookie.Value, d.Extracted)
		}
		if strings.Contains(cookie.Key, "{{") {
			cookie.Key = replacer.Replace(cookie.Key, d.Extracted)
		}
		if strings.Contains(cookie.Raw, "{{") {
			cookie.Raw = replacer.Replace(cookie.Raw, d.Extracted)
		}
		secret.Cookies[i] = cookie
	}

	// evaluate query params
	for i, query := range secret.Params {
		if strings.Contains(query.Value, "{{") {
			query.Value = replacer.Replace(query.Value, d.Extracted)
		}
		if strings.Contains(query.Key, "{{") {
			query.Key = replacer.Replace(query.Key, d.Extracted)
		}
		secret.Params[i] = query
	}

	// check username, password and token
	if strings.Contains(secret.Username, "{{") {
		secret.Username = replacer.Replace(secret.Username, d.Extracted)
	}
	if strings.Contains(secret.Password, "{{") {
		secret.Password = replacer.Replace(secret.Password, d.Extracted)
	}
	if strings.Contains(secret.Token, "{{") {
		secret.Token = replacer.Replace(secret.Token, d.Extracted)
	}

	// now attempt to parse the cookies
	secret.skipCookieParse = false
	for i, cookie := range secret.Cookies {
		if cookie.Raw != "" {
			if err := cookie.Parse(); err != nil {
				return fmt.Errorf("[%s] invalid raw cookie in cookiesAuth (cookies[%d]): %s", d.TemplatePath, i, err)
			}
			secret.Cookies[i] = cookie
		}
	}
	return nil
}

// withResolved fetches the dynamic secret if needed and, when its values can
// be applied, runs fn while holding the fetch state's read lock. This
// guarantees the rendered secrets are never read while a concurrent
// re-authentication is rewriting them. It returns the generation of the session
// fn saw, or 0 if fn did not run.
//
// A nested lookup from inside the fetch callback (the login template's
// ApplyAuth) must not wait on Fetch or its read lock, nor apply unresolved
// placeholders, so fn does not run there. Fetch errors are treated as
// non-fatal so a failed login does not terminate the entire scan.
func (d *Dynamic) withResolved(fn func()) uint64 {
	if d == nil || d.fetchingOnThisGoroutine() {
		return 0
	}
	// Fetch (re)authenticates under the write lock if the session is missing or stale.
	_ = d.Fetch(false)
	if d.fetchState == nil {
		return 0
	}
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	if d.fetchState.err != nil {
		return 0
	}
	fn()
	return d.fetchState.generation
}

// applyLocked calls apply for each strategy of the dynamic secret. A non-nil
// scope limits it to that one secret entry belonging to d; the strategies
// derived from an auto-login session belong to d.Secret, so they follow it.
// The caller must hold the read lock.
func (d *Dynamic) applyLocked(scope *Secret, apply func(AuthStrategy)) {
	applySecret := func(secret *Secret) {
		if s := secret.GetStrategy(); s != nil {
			apply(s)
		}
	}
	if scope != nil {
		applySecret(scope)
		if scope == d.Secret {
			for _, secret := range d.fetchState.autoLoginSecrets {
				applySecret(secret)
			}
		}
		return
	}
	if d.Secret != nil {
		applySecret(d.Secret)
	}
	for _, secret := range d.Secrets {
		applySecret(secret)
	}
	for _, secret := range d.fetchState.autoLoginSecrets {
		applySecret(secret)
	}
}

// GetStrategies returns the auth strategies for the dynamic secret
func (d *Dynamic) GetStrategies() []AuthStrategy {
	var strategies []AuthStrategy
	d.withResolved(func() {
		d.applyLocked(nil, func(s AuthStrategy) {
			strategies = append(strategies, s)
		})
	})
	return strategies
}

// GetStrategyFor fetches the dynamic secret if needed and returns the auth
// strategy for a single secret entry belonging to it.
func (d *Dynamic) GetStrategyFor(secret *Secret) AuthStrategy {
	if secret == nil {
		return nil
	}
	var strategy AuthStrategy
	d.withResolved(func() {
		strategy = secret.GetStrategy()
	})
	return strategy
}

// ApplyStrategies fetches (or re-authenticates) the session if needed and then
// applies each resolved auth strategy via the provided apply func while holding
// the read lock. This guarantees the rendered secret is never read at request
// time while a concurrent re-authentication is rewriting it.
// The returned generation identifies the session that was applied (0 if none).
func (d *Dynamic) ApplyStrategies(apply func(AuthStrategy)) uint64 {
	return d.applyStrategies(nil, apply)
}

// applyStrategies is ApplyStrategies limited to scope when it is non-nil.
func (d *Dynamic) applyStrategies(scope *Secret, apply func(AuthStrategy)) uint64 {
	return d.withResolved(func() {
		d.applyLocked(scope, apply)
	})
}

// SessionGeneration returns the current successful-login generation, or 0.
func (d *Dynamic) SessionGeneration() uint64 {
	if d.fetchState == nil {
		return 0
	}
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	if !d.fetchState.fetched {
		return 0
	}
	return d.fetchState.generation
}

// Fetch fetches the dynamic secret, (re)running the login flow when the session
// has not been fetched yet or has gone stale (explicitly marked, expired by
// refresh-interval, or invalidated by an observed response status code).
// if isFatal is true, it will stop the execution if the secret could not be fetched
func (d *Dynamic) Fetch(isFatal bool) error {
	if d.fetchState == nil {
		if isFatal {
			gologger.Fatal().Msgf("Could not fetch dynamic secret: Validate() must be called before Fetch()")
		}
		return errkit.New("dynamic secret not validated: call Validate() before Fetch()")
	}

	if d.fetchingOnThisGoroutine() {
		return d.fetchState.err
	}

	d.fetchState.mu.Lock()
	if d.needsFetchLocked() {
		d.runFetchLocked()
	}
	err := d.fetchState.err
	d.fetchState.mu.Unlock()

	if err != nil && isFatal {
		gologger.Fatal().Msgf("Could not fetch dynamic secret: %s\n", err)
	}
	return err
}

// needsFetchLocked reports whether the login callback must run. A failed login
// is not retried on every request, as that would send one login per scan
// request (account lockout, WAF bans). It is retried only once the refresh
// interval has passed since the failed attempt. The caller must hold the lock.
func (d *Dynamic) needsFetchLocked() bool {
	if !d.fetchState.fetched {
		if !d.fetchState.attempted {
			return true
		}
		return d.refreshInterval > 0 && time.Since(d.fetchState.fetchedAt) > d.refreshInterval
	}
	return d.isExpiredLocked()
}

// Refresh forces an immediate re-authentication, re-running the login flow
// regardless of the current session state.
func (d *Dynamic) Refresh(isFatal bool) error {
	if d.fetchState == nil {
		if isFatal {
			gologger.Fatal().Msgf("Could not refresh dynamic secret: Validate() must be called before Refresh()")
		}
		return errkit.New("dynamic secret not validated: call Validate() before Refresh()")
	}

	d.fetchState.mu.Lock()
	d.fetchState.fetched = false
	d.fetchState.stale = false
	d.runFetchLocked()
	err := d.fetchState.err
	d.fetchState.mu.Unlock()

	if err != nil && isFatal {
		gologger.Fatal().Msgf("Could not refresh dynamic secret: %s\n", err)
	}
	return err
}

// MarkStale marks the session for re-authentication on the next fetch. It is
// cheap and does not perform any network I/O; the actual re-auth happens on the
// next Fetch/ApplyStrategies call so it never runs in a response-handling path.
func (d *Dynamic) MarkStale() {
	if d.fetchState == nil {
		return
	}
	d.fetchState.mu.Lock()
	d.fetchState.stale = true
	d.fetchState.mu.Unlock()
}

// NotifyResponse inspects a response and, if its status code is configured as a
// session-expiry signal, marks the session stale so it is re-authenticated
// before the next request. It returns true if re-authentication was triggered.
//
// generation identifies the session that authenticated the request. When
// non-zero and different from the current session generation, the signal is
// ignored (a late 401 from an older session must not invalidate a fresher one).
// Pass 0 when the generation is unknown (legacy callers).
//
// Re-authentication is capped: when maxStatusReauths consecutive fresh
// sessions got only reauth status codes, the login evidently does not change
// the response, so the session is kept until a request gets another status.
func (d *Dynamic) NotifyResponse(statusCode int, generation uint64) bool {
	if d.fetchState == nil || len(d.ReauthStatusCodes) == 0 {
		return false
	}
	if d.fetchingOnThisGoroutine() {
		return false
	}
	if !d.shouldReauthOnStatus(statusCode) {
		d.recordAnswer(generation)
		return false
	}
	d.fetchState.mu.Lock()
	defer d.fetchState.mu.Unlock()
	if !d.fetchState.fetched {
		return false
	}
	if generation != 0 && generation != d.fetchState.generation {
		return false
	}
	if d.fetchState.stale {
		return true
	}
	if d.fetchState.answered.Load() {
		d.fetchState.statusReauths = 0
		d.fetchState.reauthCapLogged = false
	}
	if d.fetchState.statusReauths >= maxStatusReauths {
		if !d.fetchState.reauthCapLogged {
			d.fetchState.reauthCapLogged = true
			gologger.Warning().Msgf("dynamic secret: %d re-authentications in a row did not change the %d response; not re-authenticating again until a request gets another status", maxStatusReauths, statusCode)
		}
		return false
	}
	d.fetchState.statusReauths++
	d.fetchState.stale = true
	return true
}

// recordAnswer notes that the session for generation got a response that is
// not a reauth status code, which re-arms status-triggered re-authentication.
func (d *Dynamic) recordAnswer(generation uint64) {
	if d.fetchingOnThisGoroutine() || d.fetchState.answered.Load() {
		return
	}
	// stored under the read lock so a concurrent login cannot reset it in between
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	if d.fetchState.fetched && (generation == 0 || generation == d.fetchState.generation) {
		d.fetchState.answered.Store(true)
	}
}

// WebStorage returns the browser web storage (localStorage/sessionStorage)
// captured by a headless auto-login, fetching the session first if needed. It
// returns nil maps when no storage was captured (e.g. HTTP auto-login or a
// fetch error).
func (d *Dynamic) WebStorage() (map[string]string, map[string]string) {
	if d.fetchingOnThisGoroutine() {
		return nil, nil
	}
	_ = d.Fetch(false)
	if d.fetchState == nil {
		return nil, nil
	}
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	if d.fetchState.err != nil {
		return nil, nil
	}
	return d.fetchState.webStorageLocal, d.fetchState.webStorageSession
}

// IsExpired reports whether the session is currently considered expired/stale.
func (d *Dynamic) IsExpired() bool {
	if d.fetchState == nil {
		return false
	}
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	return d.isExpiredLocked()
}

// runFetchLocked runs the login callback. The caller must hold the write lock.
func (d *Dynamic) runFetchLocked() {
	d.fetchState.owner.Store(goroutineID())
	defer d.fetchState.owner.Store(0)
	if d.fetchCallback == nil {
		d.fetchState.err = errkit.New("dynamic secret fetch callback not set: call SetLazyFetchCallback() before Fetch()")
		return
	}
	d.fetchState.attempted = true
	d.fetchState.fetchedAt = time.Now()
	d.fetchState.err = d.fetchCallback(d)
	if d.fetchState.err != nil {
		// Lazy fetches have no caller to return the error to
		// (GetStrategies drops it so one failed login does not end the
		// scan), so say once that the secret is not applied. The
		// prefetch before the scan also returns the error to its caller.
		// Error level with a WRN label: warnings are hidden at the
		// default log level and this one must be seen.
		gologger.Error().Label("WRN").Msgf("Could not fetch dynamic secret [%s]: %s; requests to its domains are sent without it", d.TemplatePath, d.fetchState.err)
		// A failed (re-)login drops the session: requests go out without it
		// and the login is retried only as needsFetchLocked allows.
		d.fetchState.fetched = false
		d.fetchState.stale = false
		return
	}
	d.fetchState.fetched = true
	d.fetchState.stale = false
	d.fetchState.fetchedAt = time.Now()
	d.fetchState.generation++
	d.fetchState.answered.Store(false)
}

// isExpiredLocked reports whether the session needs re-authentication. The
// caller must hold at least the read lock.
func (d *Dynamic) isExpiredLocked() bool {
	if !d.fetchState.fetched {
		return false
	}
	if d.fetchState.stale {
		return true
	}
	if d.refreshInterval > 0 && time.Since(d.fetchState.fetchedAt) > d.refreshInterval {
		return true
	}
	return false
}

// shouldReauthOnStatus reports whether the given status code is configured as a
// session-expiry signal.
func (d *Dynamic) shouldReauthOnStatus(statusCode int) bool {
	for _, code := range d.ReauthStatusCodes {
		if code == statusCode {
			return true
		}
	}
	return false
}

// Error returns the error if any
func (d *Dynamic) Error() error {
	if d.fetchState == nil {
		return nil
	}
	d.fetchState.mu.RLock()
	defer d.fetchState.mu.RUnlock()
	return d.fetchState.err
}

// Close drops the in-memory session captured for this dynamic secret: the
// applied cookies/token/headers, any captured web storage and derived secrets,
// and the extracted values. It does not contact the server (sessions are left
// to expire on their own); it simply ensures nuclei does not retain live
// session material after the scan, which matters when nuclei is embedded as a
// library and the process outlives the scan. The session is also marked
// unfetched so a later reuse re-authenticates from scratch.
func (d *Dynamic) Close() {
	if d.fetchState != nil {
		d.fetchState.mu.Lock()
		d.fetchState.webStorageLocal = nil
		d.fetchState.webStorageSession = nil
		for _, s := range d.fetchState.autoLoginSecrets {
			wipeSecretSession(s)
		}
		d.fetchState.autoLoginSecrets = nil
		d.fetchState.fetched = false
		d.fetchState.attempted = false
		d.fetchState.stale = false
		d.fetchState.err = nil
		d.fetchState.mu.Unlock()
	}
	wipeSecretSession(d.Secret)
	for _, s := range d.Secrets {
		wipeSecretSession(s)
	}
	d.Extracted = nil
}

// wipeSecretSession zeroes the session-bearing fields of a secret (cookies,
// token, headers, query params and web storage), leaving non-sensitive scoping
// fields (type/domains) intact. It is a no-op on nil.
func wipeSecretSession(s *Secret) {
	if s == nil {
		return
	}
	s.Headers = nil
	s.Cookies = nil
	s.Params = nil
	s.Token = ""
	s.LocalStorage = nil
	s.SessionStorage = nil
}

func (d *Dynamic) fetchingOnThisGoroutine() bool {
	if d == nil || d.fetchState == nil {
		return false
	}
	owner := d.fetchState.owner.Load()
	return owner != 0 && owner == goroutineID()
}

func goroutineID() int64 {
	var buf [64]byte
	n := runtime.Stack(buf[:], false)
	s := buf[:n]
	const prefix = "goroutine "
	if !bytes.HasPrefix(s, []byte(prefix)) {
		return 0
	}
	s = s[len(prefix):]
	i := bytes.IndexByte(s, ' ')
	if i <= 0 {
		return 0
	}
	id, err := strconv.ParseInt(string(s[:i]), 10, 64)
	if err != nil {
		return 0
	}
	return id
}
