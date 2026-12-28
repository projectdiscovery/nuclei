// Package hoststop stops all requests to a host once one of its responses
// matches a host stop rule (-host-stop-matchers): a WAF challenge, a firewall
// denial or a rate limit page, after which every further request would only
// make the block worse and every finding would be about the block page.
//
// A rule is a name and a list of matchers in the template syntax, joined by
// matchers-condition (or by default), in a YAML list:
//
//	# host-stop-matchers.yaml
//	- name: cloudflare-challenge
//	  matchers-condition: and
//	  matchers:
//	    - type: status
//	      status: [403]
//	    - type: word
//	      part: header
//	      words: ["cf-mitigated: challenge"]
//	      case-insensitive: true
//
// Cache wraps the host errors cache, so every place that skips an unresponsive
// host also skips a stopped one.
package hoststop

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"sync"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hostratelimit"
	"github.com/projectdiscovery/nuclei/v3/pkg/utils/yaml"
)

// Rule is one host stop rule: a response that matches it stops the host.
type Rule struct {
	// Name is written to the trace log (stopped) when the rule matches.
	Name string `yaml:"name"`
	// MatchersCondition joins the matchers: "or" (default) or "and".
	MatchersCondition string              `yaml:"matchers-condition"`
	Matchers          []*matchers.Matcher `yaml:"matchers"`

	condition matchers.ConditionType
}

// Load reads and compiles the rules of a host stop matchers file.
func Load(path string) ([]*Rule, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("could not read host stop matchers: %w", err)
	}
	var rules []*Rule
	if err := yaml.UnmarshalStrict(data, &rules); err != nil {
		return nil, fmt.Errorf("could not parse host stop matchers %s: %w", path, err)
	}
	if len(rules) == 0 {
		return nil, fmt.Errorf("host stop matchers %s: no rules", path)
	}
	for i, rule := range rules {
		if rule == nil || rule.Name == "" {
			return nil, fmt.Errorf("host stop matchers %s: rule %d has no name", path, i+1)
		}
		if len(rule.Matchers) == 0 {
			return nil, fmt.Errorf("host stop matchers %s: rule %q has no matchers", path, rule.Name)
		}
		switch rule.MatchersCondition {
		case "", "or":
			rule.condition = matchers.ORCondition
		case "and":
			rule.condition = matchers.ANDCondition
		default:
			return nil, fmt.Errorf("host stop matchers %s: rule %q: unknown matchers-condition %q", path, rule.Name, rule.MatchersCondition)
		}
		for _, matcher := range rule.Matchers {
			if matcher == nil {
				return nil, fmt.Errorf("host stop matchers %s: rule %q has an empty matcher", path, rule.Name)
			}
			// an llm matcher needs the scan's client, which only a template's
			// operators receive: without it the rule would load and never match
			if matcher.GetType() == matchers.LLMMatcher {
				return nil, fmt.Errorf("host stop matchers %s: rule %q: llm matchers are not supported in host stop rules", path, rule.Name)
			}
			if err := matcher.CompileMatchers(); err != nil {
				return nil, fmt.Errorf("host stop matchers %s: rule %q: %w", path, rule.Name, err)
			}
		}
	}
	return rules, nil
}

// MatchFunc matches one matcher against a protocol's response data.
type MatchFunc func(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string)

// matches reports whether the response data matches the rule.
func (rule *Rule) matches(data map[string]interface{}, match MatchFunc) bool {
	for _, matcher := range rule.Matchers {
		matched, _ := match(data, matcher)
		if matched && rule.condition == matchers.ORCondition {
			return true
		}
		if !matched && rule.condition == matchers.ANDCondition {
			return false
		}
	}
	return rule.condition == matchers.ANDCondition
}

// Cache is the host errors cache with host stop rules on top: a stopped host is
// skipped for the rest of the scan, whatever its later responses or errors.
type Cache struct {
	// inner is the host errors cache, nil when -max-host-error is off.
	inner hosterrorscache.CacheInterface
	rules []*Rule
	// matchers is the rules' matchers as JSON, to tell which parts they read
	matchers []byte
	// stopped (host:port -> rule name) is shared by the caches WithInner returns
	stopped *sync.Map
}

var _ hosterrorscache.CacheInterface = (*Cache)(nil)

// New wraps the host errors cache (nil when there is none) with the rules.
func New(inner hosterrorscache.CacheInterface, rules []*Rule) *Cache {
	all := make([]*matchers.Matcher, 0, len(rules))
	for _, rule := range rules {
		all = append(all, rule.Matchers...)
	}
	// a matcher that cannot be encoded is taken to read every part
	encoded, err := json.Marshal(all)
	if err != nil {
		encoded = nil
	}
	return &Cache{inner: inner, rules: rules, matchers: encoded, stopped: &sync.Map{}}
}

// WithInner returns a cache with the same rules and the same stopped hosts
// over another host errors cache (nil for none): an SDK execution whose own
// options turn host errors off still honours the engine's stops.
func (c *Cache) WithInner(inner hosterrorscache.CacheInterface) *Cache {
	return &Cache{inner: inner, rules: c.rules, matchers: c.matchers, stopped: c.stopped}
}

// Reads reports whether a rule may read one of the response parts, such as
// raw_body, which the http protocol keeps only when something reads it.
func (c *Cache) Reads(parts ...string) bool {
	for _, part := range parts {
		if c.matchers == nil || bytes.Contains(c.matchers, []byte(part)) {
			return true
		}
	}
	return false
}

// Match returns the name of the first rule the response data matches, or "".
func (c *Cache) Match(data map[string]interface{}, match MatchFunc) string {
	for _, rule := range c.rules {
		if rule.matches(data, match) {
			return rule.Name
		}
	}
	return ""
}

// NeedsResponse reports whether a rule matches on the full response, which the
// http protocol then builds even when the template itself does not need it.
func (c *Cache) NeedsResponse() bool {
	for _, rule := range c.rules {
		for _, matcher := range rule.Matchers {
			if matcher.NeedsResponse() {
				return true
			}
		}
	}
	return false
}

// Stop stops every further request to the input's host:port. It reports
// whether this call stopped it, false when it was stopped already.
func (c *Cache) Stop(ctx *contextargs.Context, rule string) bool {
	_, loaded := c.stopped.LoadOrStore(key(ctx), rule)
	return !loaded
}

// Stopped returns the rule that stopped the input's host, if one did.
func (c *Cache) Stopped(ctx *contextargs.Context) (string, bool) {
	rule, ok := c.stopped.Load(key(ctx))
	if !ok {
		return "", false
	}
	return rule.(string), true
}

// key is the input's host:port. An IP the input is pinned to (-sa) is left
// out: a block page is one site's answer, and the other sites behind the same
// address, such as a CDN's, are not stopped with it.
func key(ctx *contextargs.Context) string {
	meta := ctx.MetaInput
	if meta.CustomIP != "" && meta.Hostname() != "" {
		meta = meta.Clone()
		meta.CustomIP = ""
	}
	return hostratelimit.NormalizeHostPort(meta.Address())
}

// SetVerbose implements hosterrorscache.CacheInterface.
func (c *Cache) SetVerbose(verbose bool) {
	if c.inner != nil {
		c.inner.SetVerbose(verbose)
	}
}

// Close implements hosterrorscache.CacheInterface.
func (c *Cache) Close() {
	if c.inner != nil {
		c.inner.Close()
	}
}

// Check returns true when the host is stopped or, by the inner cache, unresponsive.
func (c *Cache) Check(protoType string, ctx *contextargs.Context) bool {
	if _, ok := c.Stopped(ctx); ok {
		return true
	}
	return c.inner != nil && c.inner.Check(protoType, ctx)
}

// Remove implements hosterrorscache.CacheInterface; a stop is never removed.
func (c *Cache) Remove(ctx *contextargs.Context) {
	if c.inner != nil {
		c.inner.Remove(ctx)
	}
}

// MarkFailed implements hosterrorscache.CacheInterface.
func (c *Cache) MarkFailed(protoType string, ctx *contextargs.Context, err error) {
	if c.inner != nil {
		c.inner.MarkFailed(protoType, ctx, err) //nolint:staticcheck // delegates the deprecated method as is
	}
}

// MarkFailedOrRemove implements hosterrorscache.CacheInterface; a stop is never removed.
func (c *Cache) MarkFailedOrRemove(protoType string, ctx *contextargs.Context, err error) {
	if c.inner != nil {
		c.inner.MarkFailedOrRemove(protoType, ctx, err)
	}
}

// IsPermanentErr implements hosterrorscache.CacheInterface.
func (c *Cache) IsPermanentErr(ctx *contextargs.Context, err error) bool {
	return c.inner != nil && c.inner.IsPermanentErr(ctx, err)
}
