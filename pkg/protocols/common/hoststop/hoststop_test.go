package hoststop

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/hosterrorscache"
	"github.com/stretchr/testify/require"
)

const rulesYAML = `
- name: challenge
  matchers-condition: and
  matchers:
    - type: status
      status: [403]
    - type: word
      part: header
      words: ["cf-mitigated: challenge"]
      case-insensitive: true
- name: rate
  matchers:
    - type: status
      status: [429]
    - type: regex
      regex: ["(?i)too many requests"]
`

func writeRules(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "rules.yaml")
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// match is a stand-in for a protocol's match function: status and part lookups only.
func match(data map[string]interface{}, matcher *matchers.Matcher) (bool, []string) {
	switch matcher.GetType() {
	case matchers.StatusMatcher:
		return matcher.Result(matcher.MatchStatusCode(data["status_code"].(int))), nil
	case matchers.WordsMatcher:
		part := matcher.Part
		if part == "" {
			part = "body"
		}
		return matcher.ResultWithMatchedSnippet(matcher.MatchWords(data[part].(string), data))
	case matchers.RegexMatcher:
		part := matcher.Part
		if part == "" {
			part = "body"
		}
		return matcher.ResultWithMatchedSnippet(matcher.MatchRegex(data[part].(string)))
	}
	return false, nil
}

func response(status int, header, body string) map[string]interface{} {
	return map[string]interface{}{"status_code": status, "header": header, "body": body}
}

func TestLoadAndMatch(t *testing.T) {
	rules, err := Load(writeRules(t, rulesYAML))
	require.NoError(t, err)
	cache := New(nil, rules)

	require.Equal(t, "challenge", cache.Match(response(403, "Server: cloudflare\r\nCf-Mitigated: challenge\r\n", "Just a moment"), match))
	require.Equal(t, "", cache.Match(response(403, "Server: cloudflare\r\n", "Forbidden"), match), "and: every matcher must match")
	require.Equal(t, "rate", cache.Match(response(429, "", ""), match), "or: one matcher is enough")
	require.Equal(t, "rate", cache.Match(response(200, "", "Too Many Requests"), match))
	require.Equal(t, "", cache.Match(response(200, "Server: nginx\r\n", "hello"), match))
}

func TestLoadRefusesBadFiles(t *testing.T) {
	for name, content := range map[string]string{
		"empty":           "[]",
		"no name":         "- matchers: [{type: status, status: [403]}]",
		"no matchers":     "- name: x",
		"bad condition":   "- name: x\n  matchers-condition: xor\n  matchers: [{type: status, status: [403]}]",
		"bad matcher":     "- name: x\n  matchers: [{type: regex, regex: ['(']}]",
		"unknown field":   "- name: x\n  matcher: [{type: status, status: [403]}]",
		"not a list":      "name: x",
		"no matcher type": "- name: x\n  matchers: [{status: [403]}]",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Load(writeRules(t, content))
			require.Error(t, err)
		})
	}
	_, err := Load(filepath.Join(t.TempDir(), "missing.yaml"))
	require.Error(t, err)
}

func TestStopIsStickyAndPerHost(t *testing.T) {
	inner := hosterrorscache.New(3, hosterrorscache.DefaultMaxHostsCount, nil)
	cache := New(inner, nil)
	blocked := contextargs.NewWithInput(context.TODO(), "https://blocked.example/path")
	sameHost := contextargs.NewWithInput(context.TODO(), "https://blocked.example:443/other")
	other := contextargs.NewWithInput(context.TODO(), "https://other.example/")

	require.False(t, cache.Check("http", blocked))
	cache.Stop(blocked, "challenge")
	require.True(t, cache.Check("http", sameHost), "a stop covers the whole host:port")
	require.False(t, cache.Check("http", other))

	// a later success resets the host errors, never the stop
	cache.MarkFailedOrRemove("http", blocked, nil)
	cache.Remove(blocked)
	rule, ok := cache.Stopped(sameHost)
	require.True(t, ok)
	require.Equal(t, "challenge", rule)

	// the first rule that stopped a host stays its reason
	cache.Stop(blocked, "rate")
	rule, _ = cache.Stopped(blocked)
	require.Equal(t, "challenge", rule)

	// host errors still count through the wrapper
	timeout := errors.New("net/http: timeout awaiting response headers")
	for range 3 {
		cache.MarkFailedOrRemove("http", other, timeout)
	}
	require.True(t, cache.Check("http", other))
}

// With -sa an input is pinned to one of its IPs. A stop is the site's, so it
// does not reach the other sites behind the same IP, such as a CDN's, and it
// covers the site whichever of its IPs answered.
func TestStopIsPerSiteWithAPinnedIP(t *testing.T) {
	cache := New(nil, nil)
	pinned := func(input, ip string) *contextargs.Context {
		ctx := contextargs.NewWithInput(context.TODO(), input)
		ctx.MetaInput.CustomIP = ip
		return ctx
	}
	blocked := pinned("https://blocked.example", "203.0.113.7")
	neighbour := pinned("https://neighbour.example", "203.0.113.7")
	otherIP := pinned("https://blocked.example", "203.0.113.8")

	cache.Stop(blocked, "challenge")
	require.True(t, cache.Check("http", blocked))
	require.False(t, cache.Check("http", neighbour), "another site on the same IP is not stopped")
	require.True(t, cache.Check("http", otherIP), "the site is stopped on all its IPs")

	// an input that is an IP is still keyed by it
	ipInput := pinned("https://203.0.113.9", "203.0.113.9")
	cache.Stop(ipInput, "challenge")
	require.True(t, cache.Check("http", contextargs.NewWithInput(context.TODO(), "https://203.0.113.9")))
}

func TestWithoutHostErrorsCache(t *testing.T) {
	cache := New(nil, nil)
	ctx := contextargs.NewWithInput(context.TODO(), "https://example.com")
	cache.MarkFailedOrRemove("http", ctx, errors.New("i/o timeout"))
	require.False(t, cache.Check("http", ctx))
	require.False(t, cache.IsPermanentErr(ctx, errors.New("x")))
	cache.Stop(ctx, "rule")
	require.True(t, cache.Check("http", ctx))
	cache.Close()
}

func TestNeedsResponse(t *testing.T) {
	rules, err := Load(writeRules(t, rulesYAML))
	require.NoError(t, err)
	require.False(t, New(nil, rules).NeedsResponse(), "status, header and body rules do not need the full response")

	rules, err = Load(writeRules(t, `
- name: block-page
  matchers:
    - type: word
      part: response
      words: ["Access denied"]
`))
	require.NoError(t, err)
	require.True(t, New(nil, rules).NeedsResponse())
}

func TestReads(t *testing.T) {
	rules, err := Load(writeRules(t, rulesYAML))
	require.NoError(t, err)
	require.False(t, New(nil, rules).Reads("raw_body", "raw_response"))

	rules, err = Load(writeRules(t, `
- name: raw
  matchers:
    - type: word
      part: raw_body
      words: ["Access denied"]
`))
	require.NoError(t, err)
	require.True(t, New(nil, rules).Reads("raw_body", "raw_response"))
}

func TestStopReportsTheFirstStop(t *testing.T) {
	cache := New(nil, nil)
	ctx := contextargs.NewWithInput(context.Background(), "https://example.com")
	require.True(t, cache.Stop(ctx, "first"))
	require.False(t, cache.Stop(ctx, "second"), "a host is stopped once")
	rule, _ := cache.Stopped(ctx)
	require.Equal(t, "first", rule)
}

// WithInner keeps the rules and the stopped hosts and swaps the host errors cache.
func TestWithInner(t *testing.T) {
	rules, err := Load(writeRules(t, rulesYAML))
	require.NoError(t, err)
	inner := hosterrorscache.New(1, hosterrorscache.DefaultMaxHostsCount, nil)
	cache := New(inner, rules)
	without := cache.WithInner(nil)

	blocked := contextargs.NewWithInput(context.Background(), "https://blocked.example")
	cache.Stop(blocked, "challenge")
	_, ok := without.Stopped(blocked)
	require.True(t, ok, "stops are shared")

	failing := contextargs.NewWithInput(context.Background(), "https://failing.example")
	for range 3 {
		cache.MarkFailedOrRemove("http", failing, errors.New("i/o timeout"))
	}
	require.True(t, cache.Check("http", failing))
	require.False(t, without.Check("http", failing), "host errors come from the inner cache only")
	require.Equal(t, "challenge", without.Match(response(403, "cf-mitigated: challenge", ""), match))
}

// An llm matcher would load and never match, as host stop rules get no llm client.
func TestLoadRefusesLLMRules(t *testing.T) {
	_, err := Load(writeRules(t, "- name: x\n  matchers: [{type: llm, part: body, prompt: 'is this a block page?'}]"))
	require.ErrorContains(t, err, "llm matchers are not supported")
}
