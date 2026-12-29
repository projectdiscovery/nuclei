package contextargs

import (
	"context"
	"net/http"
	"net/http/cookiejar"
	"strings"
	"sync/atomic"

	"github.com/projectdiscovery/fastdialer/fastdialer"
	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/portutil"
	mapsutil "github.com/projectdiscovery/utils/maps"
	sliceutil "github.com/projectdiscovery/utils/slice"
	stringsutil "github.com/projectdiscovery/utils/strings"
	urlutil "github.com/projectdiscovery/utils/url"
	"golang.org/x/net/idna"
)

var (
	// reservedPorts contains list of reserved ports for non-network requests in nuclei
	reservedPorts = []string{"80", "443", "8080", "8443", "8081", "53"}
)

// InteractionOwner names the resume entry that owns an execution's interaction
// traffic: the key the progress is saved under and the position of the target
// the execution runs. An interaction result arrives after the execution that
// registered it returned, and this is what lets the scan reopen exactly that
// target instead of the whole template or the whole scan.
type InteractionOwner struct {
	// ResumeKey is the key the progress of this execution is saved under, which
	// is the template ID for a template spray and the host-spray key for one
	// target running every template.
	ResumeKey string
	// Index is the position of the target in the input list the progress is
	// saved against.
	Index uint32
}

// Context implements a shared context struct to share information across multiple templates within a workflow
type Context struct {
	ctx context.Context

	// Meta is the target for the executor
	MetaInput *MetaInput

	// CookieJar shared within workflow's http templates
	CookieJar *cookiejar.Jar
	// activeJar overrides CookieJar when an execution needs a custom http.CookieJar
	// (e.g. an isolated copy-on-write jar over CookieJar).
	activeJar http.CookieJar

	// InteractionOwner is set by the scan for an execution whose interactions
	// have to be traced back to the target they ran for, and is copied to the
	// contexts of the templates a workflow runs.
	InteractionOwner *InteractionOwner

	// Args is a workflow shared key-value store
	args              *mapsutil.SyncLockMap[string, interface{}]
	templateVariables *mapsutil.SyncLockMap[string, struct{}]
}

// Create a new contextargs instance
func New(ctx context.Context) *Context {
	return NewWithInput(ctx, "")
}

// NewWithMetaInput creates a new contextargs instance with meta input
func NewWithMetaInput(ctx context.Context, input *MetaInput) *Context {
	n := New(ctx)
	n.MetaInput = input
	return n
}

// Create a new contextargs instance with input string
func NewWithInput(ctx context.Context, input string) *Context {
	jar, err := cookiejar.New(nil)
	if err != nil {
		gologger.Error().Msgf("contextargs: could not create cookie jar: %s\n", err)
	}
	metaInput := NewMetaInput()
	metaInput.Input = input
	return &Context{
		ctx:       ctx,
		MetaInput: metaInput,
		CookieJar: jar,
		args: &mapsutil.SyncLockMap[string, interface{}]{
			Map:      make(map[string]interface{}),
			ReadOnly: atomic.Bool{},
		},
		templateVariables: &mapsutil.SyncLockMap[string, struct{}]{
			Map:      make(map[string]struct{}),
			ReadOnly: atomic.Bool{},
		},
	}
}

// Context returns the context of the current contextargs
func (ctx *Context) Context() context.Context {
	return ctx.ctx
}

type resolveOverrideKey string

func normalizeOverrideHost(host string) string {
	host = strings.TrimSpace(host)
	if ascii, err := idna.ToASCII(host); err == nil && ascii != "" {
		host = ascii
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// WithCustomIP returns ctx with dials to the hostname of input pinned to its
// CustomIP. Dials made with ctx to other hosts, such as redirect targets or a
// proxy, are resolved as usual.
func WithCustomIP(ctx context.Context, input *MetaInput) context.Context {
	if input == nil || input.CustomIP == "" {
		return ctx
	}
	hostname := input.Hostname()
	if hostname == "" {
		return ctx
	}
	ctx = fastdialer.WithResolveOverride(ctx, hostname, input.CustomIP)
	return context.WithValue(ctx, resolveOverrideKey(normalizeOverrideHost(hostname)), input.CustomIP)
}

// ResolveOverride returns the CustomIP pinned for hostname in ctx, if any.
func ResolveOverride(ctx context.Context, hostname string) string {
	if ctx == nil || hostname == "" {
		return ""
	}
	ip, _ := ctx.Value(resolveOverrideKey(normalizeOverrideHost(hostname))).(string)
	return ip
}

// ReplaceValues drops every key in drop, then sets every value in values, so a
// key that is in both keeps its new value.
func (ctx *Context) ReplaceValues(values map[string]interface{}, drop []string) {
	ctx.args.Lock()
	for _, key := range drop {
		delete(ctx.args.Map, key)
	}
	for key, value := range values {
		ctx.args.Map[key] = value
	}
	ctx.args.Unlock()

	for _, key := range drop {
		ctx.clearTemplateVariable(key)
	}
	for key := range values {
		ctx.clearTemplateVariable(key)
	}
}

// Set the specific key-value pair
func (ctx *Context) Set(key string, value interface{}) {
	_ = ctx.args.Set(key, value)
	ctx.clearTemplateVariable(key)
}

func (ctx *Context) hasArgs() bool {
	return !ctx.args.IsEmpty()
}

// Merge the key-value pairs
func (ctx *Context) Merge(args map[string]interface{}) {
	_ = ctx.args.Merge(args)
	for key := range args {
		ctx.clearTemplateVariable(key)
	}
}

// MergeTemplateVariables merges values produced from template variables.
func (ctx *Context) MergeTemplateVariables(args map[string]interface{}) {
	_ = ctx.args.Merge(args)
	for key := range args {
		ctx.setTemplateVariable(key)
	}
}

// Add the specific key-value pair
func (ctx *Context) Add(key string, v interface{}) {
	values, ok := ctx.args.Get(key)
	if !ok {
		ctx.Set(key, v)
	}

	// If the key exists, append the value to the existing value
	switch v := v.(type) {
	case []string:
		if values, ok := values.([]string); ok {
			values = append(values, v...)
			ctx.Set(key, values)
		}
	case string:
		if values, ok := values.(string); ok {
			tmp := []string{values, v}
			ctx.Set(key, tmp)
		}
	default:
		values, _ := ctx.Get(key)
		ctx.Set(key, []interface{}{values, v})
	}
}

// UseNetworkPort updates input with required/default network port for that template.
// The template port is used when:
//   - the input has no port at all, OR
//   - the input port is a reserved HTTP/DNS port AND the port was not explicitly
//     specified by the user (i.e. the input contains a URL scheme, meaning the
//     port was implied by the scheme, not typed by the operator).
//
// When the operator explicitly writes "target:80" (no scheme), that port is
// intentional (e.g. an SSH service running on port 80) and must not be replaced.
func (ctx *Context) UseNetworkPort(port string, excludePorts string) error {
	ignorePorts := reservedPorts
	if excludePorts != "" {
		ignorePorts = resolvePortList(strings.Split(excludePorts, ","))
		ignorePorts = sliceutil.Dedupe(ignorePorts)
	}
	if port == "" {
		// if template does not contain port, do nothing
		return nil
	}
	target, err := parseTarget(ctx.MetaInput.Input)
	if err != nil {
		return err
	}
	if target.Host == "" {
		// urlutil.Parse drops the host of a single-label name such as
		// "https://intranet", which would turn the template port into ":port".
		target.Host = rawInputHost(ctx.MetaInput.Input)
	}
	inputPort := target.Port()
	if inputPort == "" {
		// No port in input at all — use the template port.
		target.UpdatePort(port)
		ctx.MetaInput.Input = target.Host
		return nil
	}
	// The input has an explicit port. Only override a reserved port when the
	// input included a URL scheme (http:// / https://), which means the port was
	// implied by the scheme rather than deliberately typed by the operator.
	// A bare "host:port" form (no scheme) means the operator chose that port
	// on purpose and we must not overwrite it.
	hasScheme := strings.Contains(ctx.MetaInput.Input, "://")
	if hasScheme && stringsutil.EqualFoldAny(inputPort, ignorePorts...) {
		target.UpdatePort(port)
		ctx.MetaInput.Input = target.Host
	}
	return nil
}

// rawInputHost returns the host part of an input without relying on
// urlutil.Parse: scheme, userinfo, path, query and fragment are stripped.
func rawInputHost(input string) string {
	if _, rest, ok := strings.Cut(input, "://"); ok {
		input = rest
	}
	if i := strings.IndexAny(input, "/?#"); i >= 0 {
		input = input[:i]
	}
	if i := strings.LastIndex(input, "@"); i >= 0 {
		input = input[i+1:]
	}
	return input
}

// Port returns the port of the target. A portless http or https input takes the
// port its scheme implies, matching MetaInput.Port.
func (ctx *Context) Port() string {
	target, err := parseTarget(ctx.MetaInput.Input)
	if err != nil {
		return ""
	}
	if port := target.Port(); port != "" {
		return port
	}
	return defaultPortForScheme(target.Scheme)
}

// Get the value with specific key if exists
func (ctx *Context) Get(key string) (interface{}, bool) {
	if !ctx.hasArgs() {
		return nil, false
	}

	return ctx.args.Get(key)
}

func (ctx *Context) GetAll() map[string]interface{} {
	if !ctx.hasArgs() {
		return nil
	}

	return ctx.args.Clone().Map
}

// GetTemplateVariables returns values currently owned by template variable
// evaluation.
func (ctx *Context) GetTemplateVariables() map[string]interface{} {
	if ctx.templateVariables == nil || ctx.templateVariables.IsEmpty() {
		return nil
	}

	values := make(map[string]interface{})
	for key := range ctx.templateVariables.Clone().Map {
		value, ok := ctx.Get(key)
		if ok {
			values[key] = value
		}
	}

	return values
}

func (ctx *Context) setTemplateVariable(key string) {
	if ctx.templateVariables == nil {
		ctx.templateVariables = &mapsutil.SyncLockMap[string, struct{}]{
			Map:      make(map[string]struct{}),
			ReadOnly: atomic.Bool{},
		}
	}
	_ = ctx.templateVariables.Set(key, struct{}{})
}

func (ctx *Context) clearTemplateVariable(key string) {
	if ctx.templateVariables == nil {
		return
	}
	ctx.templateVariables.Delete(key)
}

func (ctx *Context) ForEach(f func(string, interface{})) {
	_ = ctx.args.Iterate(func(k string, v interface{}) error {
		f(k, v)
		return nil
	})
}

// Has check if the key exists
func (ctx *Context) Has(key string) bool {
	return ctx.hasArgs() && ctx.args.Has(key)
}

func (ctx *Context) HasArgs() bool {
	return !ctx.args.IsEmpty()
}

func (ctx *Context) Clone() *Context {
	newCtx := &Context{
		ctx:               ctx.ctx,
		MetaInput:         ctx.MetaInput.Clone(),
		args:              ctx.args.Clone(),
		templateVariables: ctx.templateVariables.Clone(),
		CookieJar:         ctx.CookieJar,
		activeJar:         ctx.activeJar,
		InteractionOwner:  ctx.InteractionOwner,
	}
	return newCtx
}

// SetActiveCookieJar sets a custom http.CookieJar to use for HTTP requests
// without replacing CookieJar.
func (ctx *Context) SetActiveCookieJar(jar http.CookieJar) {
	ctx.activeJar = jar
}

// ActiveCookieJar returns the custom active jar if set, or CookieJar otherwise.
func (ctx *Context) ActiveCookieJar() http.CookieJar {
	if ctx.activeJar != nil {
		return ctx.activeJar
	}
	if ctx.CookieJar != nil {
		return ctx.CookieJar
	}
	return nil
}

func (ctx *Context) CloneWithContext(parent context.Context) *Context {
	cloned := ctx.Clone()
	cloned.ctx = parent
	return cloned
}

// resolvePortList converts a list of port strings (numeric or service names) to numeric port strings.
func resolvePortList(ports []string) []string {
	resolved := make([]string, 0, len(ports))
	for _, p := range ports {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if r, err := portutil.ResolvePort(p); err == nil {
			resolved = append(resolved, r)
		}
	}
	return resolved
}

// GetCopyIfHostOutdated returns a new contextargs if the host is outdated
func GetCopyIfHostOutdated(ctx *Context, url string) *Context {
	return copyIfOutdated(ctx, url, false)
}

// GetCopyIfAddressOutdated is GetCopyIfHostOutdated for the host errors cache.
// It also copies an input without a scheme when url has one, so that Address
// gives the port url goes to: a scheme-less input resolves to port 80, while an
// https url without a port goes to 443, where the transport records failures.
func GetCopyIfAddressOutdated(ctx *Context, url string) *Context {
	return copyIfOutdated(ctx, url, true)
}

// copyIfOutdated returns a copy of ctx for url when ctx has no input, or when
// url changes the host or the scheme. An input without a scheme matches any
// scheme unless fillScheme is set.
func copyIfOutdated(ctx *Context, url string, fillScheme bool) *Context {
	if ctx.MetaInput.Input == "" {
		newctx := ctx.Clone()
		newctx.MetaInput.Input = url
		return newctx
	}
	orig, _ := parseTarget(ctx.MetaInput.Input)
	newURL, _ := urlutil.Parse(url)

	if orig == nil || newURL == nil {
		return ctx
	}

	schemeChanged := newURL.Scheme != "" && !strings.EqualFold(orig.Scheme, newURL.Scheme) &&
		(orig.Scheme != "" || fillScheme)
	if orig.Host != newURL.Host || schemeChanged {
		newCtx := ctx.Clone()
		if newURL.Scheme != "" {
			newCtx.MetaInput.Input = newURL.Scheme + "://" + newURL.Host
		} else {
			newCtx.MetaInput.Input = newURL.Host
		}
		return newCtx
	}
	return ctx
}
