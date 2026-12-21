package http

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/internal/tests/testutils"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz"
	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/analyzers"
	"github.com/projectdiscovery/nuclei/v3/pkg/model"
	"github.com/projectdiscovery/nuclei/v3/pkg/model/types/severity"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

func TestCanCluster(t *testing.T) {
	req := &Request{Unsafe: true}
	require.False(t, req.IsClusterable(), "could cluster unsafe request")

	req = &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	newReq := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	require.True(t, req.IsClusterable(), "could not cluster GET request")
	require.True(t, req.IsClusterable(), "could not cluster GET request")
	require.Equal(t, req.TmplClusterKey(), newReq.TmplClusterKey(), "cluster keys should be equal")
}

func TestIsClusterable(t *testing.T) {
	t.Run("simple GET is clusterable", func(t *testing.T) {
		req := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
		require.True(t, req.IsClusterable())
	})

	t.Run("error matchers prevent clustering", func(t *testing.T) {
		req := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
		req.Matchers = []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.ErrorMatcher}}}
		require.False(t, req.IsClusterable())
	})

	t.Run("payloads prevent clustering", func(t *testing.T) {
		req := &Request{
			Path:     []string{"{{BaseURL}}"},
			Method:   HTTPMethodTypeHolder{MethodType: HTTPGet},
			Payloads: map[string]interface{}{"user": "admin"},
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("fuzzing prevents clustering", func(t *testing.T) {
		req := &Request{
			Path:    []string{"{{BaseURL}}"},
			Method:  HTTPMethodTypeHolder{MethodType: HTTPGet},
			Fuzzing: []*fuzz.Rule{{}},
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("raw requests prevent clustering", func(t *testing.T) {
		req := &Request{
			Raw: []string{"GET / HTTP/1.1\r\nHost: {{Hostname}}\r\n\r\n"},
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("body prevents clustering", func(t *testing.T) {
		req := &Request{
			Path:   []string{"{{BaseURL}}"},
			Method: HTTPMethodTypeHolder{MethodType: HTTPPost},
			Body:   "key=value",
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("unsafe prevents clustering", func(t *testing.T) {
		req := &Request{Unsafe: true, Raw: []string{"GET / HTTP/1.1\r\n\r\n"}}
		require.False(t, req.IsClusterable())
	})

	t.Run("named request prevents clustering", func(t *testing.T) {
		req := &Request{
			Path:   []string{"{{BaseURL}}"},
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
			Name:   "login-check",
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("retry-after prevents clustering", func(t *testing.T) {
		req := &Request{
			Path:       []string{"{{BaseURL}}"},
			Method:     HTTPMethodTypeHolder{MethodType: HTTPGet},
			RetryAfter: true,
		}
		require.False(t, req.IsClusterable())
	})

	t.Run("redirects do not prevent clustering", func(t *testing.T) {
		req := &Request{
			Path:      []string{"{{BaseURL}}"},
			Method:    HTTPMethodTypeHolder{MethodType: HTTPGet},
			Redirects: true,
		}
		require.True(t, req.IsClusterable())
	})

	t.Run("protocol-redirects do not prevent clustering", func(t *testing.T) {
		req := &Request{
			Path:              []string{"{{BaseURL}}"},
			Method:            HTTPMethodTypeHolder{MethodType: HTTPGet},
			Redirects:         true,
			ProtocolRedirects: true,
		}
		require.True(t, req.IsClusterable())
	})

	nonClusterable := []struct {
		name string
		req  *Request
	}{
		{"signature prevents clustering", &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Signature: SignatureTypeHolder{Value: AWSSignature}}},
		{"self-contained prevents clustering", &Request{Path: []string{"https://example.com"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, SelfContained: true}},
		{"analyzer prevents clustering", &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Analyzer: &analyzers.AnalyzerTemplate{Name: "time_delay"}}},
		{"duration matcher prevents clustering", &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Operators: operators.Operators{Matchers: []*matchers.Matcher{{DSL: []string{"duration >= 5"}}}}}},
		{"duration extractor prevents clustering", &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Operators: operators.Operators{Extractors: []*extractors.Extractor{{Part: "duration"}}}}},
		{"uncompiled raw_body matcher prevents clustering", &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Operators: operators.Operators{Matchers: []*matchers.Matcher{{Part: "raw_body", Words: []string{"ok"}}}}}},
	}
	for _, tc := range nonClusterable {
		t.Run(tc.name, func(t *testing.T) {
			require.False(t, tc.req.IsClusterable())
		})
	}

	t.Run("compiled duration and raw_body requests are not clusterable", func(t *testing.T) {
		opts := testutils.DefaultOptions.Copy()
		testutils.Init(opts)
		newExecOpts := func(id string) *testutils.TemplateInfo {
			return &testutils.TemplateInfo{
				ID:   id,
				Info: model.Info{SeverityHolder: severity.Holder{Severity: severity.Info}, Name: "test"},
			}
		}

		plainOpts := testutils.NewMockExecuterOptions(opts, newExecOpts("compiled-plain"))
		plain := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
		require.NoError(t, plain.Compile(plainOpts))
		require.True(t, plain.sharesResponse)
		require.True(t, plain.IsClusterable())

		timed := &Request{
			Path:   []string{"{{BaseURL}}"},
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
			Operators: operators.Operators{Matchers: []*matchers.Matcher{{
				Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher},
				DSL:  []string{"duration >= 5"},
			}}},
		}
		require.NoError(t, timed.Compile(plainOpts))
		require.False(t, timed.sharesResponse)
		require.False(t, timed.IsClusterable())

		flowOpts := testutils.NewMockExecuterOptions(opts, newExecOpts("compiled-flow-duration"))
		flowOpts.Flow = "http(1) && template.duration > 5"
		flowTimed := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
		require.NoError(t, flowTimed.Compile(flowOpts))
		require.False(t, flowTimed.sharesResponse)
		require.False(t, flowTimed.IsClusterable())

		rawReader := &Request{
			Path:   []string{"{{BaseURL}}"},
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
			Operators: operators.Operators{Extractors: []*extractors.Extractor{{
				Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
				Part:  "raw_body",
				Regex: []string{"ok"},
			}}},
		}
		require.NoError(t, rawReader.Compile(plainOpts))
		require.False(t, rawReader.IsClusterable())
	})
}

// A cluster sends its first member's request for every member, so a race block
// would force its race_count on the others, or lose it to a plain one (#8280).
//
//nolint:exhaustruct,exhaustruct_v5 // fixtures keep zero-value defaults
func TestIsClusterableRace(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		race        bool
		count       int
		pipeline    bool
		clusterable bool
	}{
		{name: "race with race_count is not clusterable", race: true, count: 5},
		// without race_count, race runs as any other block
		{name: "race without race_count is clusterable", race: true, clusterable: true},
		// a pipelined block sends its request differently from a plain one
		{name: "race with race_count in a pipeline is not clusterable", race: true, count: 5, pipeline: true},
		{name: "pipeline is not clusterable", pipeline: true},
		{name: "race_count without race is clusterable", count: 5, clusterable: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			req := &Request{
				Path:               []string{"{{BaseURL}}"},
				Method:             HTTPMethodTypeHolder{MethodType: HTTPGet},
				Race:               test.race,
				RaceNumberRequests: test.count,
				Pipeline:           test.pipeline,
			}
			require.Equal(t, test.clusterable, req.IsClusterable())
		})
	}
}

func TestTmplClusterKeyIdempotent(t *testing.T) {
	req := &Request{
		Path:         []string{"{{BaseURL}}/admin"},
		Method:       HTTPMethodTypeHolder{MethodType: HTTPGet},
		MaxRedirects: 5,
		Redirects:    true,
		Headers:      map[string]string{"X-Custom": "test"},
	}
	key1 := req.TmplClusterKey()
	key2 := req.TmplClusterKey()
	require.Equal(t, key1, key2, "cluster key should be deterministic")
}

func TestTmplClusterKeyIdenticalRequests(t *testing.T) {
	make := func() *Request {
		return &Request{
			Path:          []string{"{{BaseURL}}"},
			Method:        HTTPMethodTypeHolder{MethodType: HTTPGet},
			MaxRedirects:  3,
			DisableCookie: true,
			Redirects:     true,
			Headers:       map[string]string{"Accept": "text/html"},
		}
	}
	require.Equal(t, make().TmplClusterKey(), make().TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnMethod(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	other := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPPost}}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnMaxRedirects(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, MaxRedirects: 5}
	other := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, MaxRedirects: 10}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnDisableCookie(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, DisableCookie: false}
	other := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, DisableCookie: true}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnRedirects(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Redirects: false}
	other := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Redirects: true}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnProtocolRedirects(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Redirects: true}
	withProto := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Redirects: true, ProtocolRedirects: true}
	require.NotEqual(t, base.TmplClusterKey(), withProto.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnHostRedirects(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	withHost := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, HostRedirects: true}
	require.NotEqual(t, base.TmplClusterKey(), withHost.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnPath(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}/a"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	other := &Request{Path: []string{"{{BaseURL}}/b"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnMultiplePaths(t *testing.T) {
	base := &Request{Path: []string{"{{BaseURL}}/a", "{{BaseURL}}/b"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	other := &Request{Path: []string{"{{BaseURL}}/a", "{{BaseURL}}/c"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyDiffersOnHeaders(t *testing.T) {
	base := &Request{
		Path:    []string{"{{BaseURL}}"},
		Method:  HTTPMethodTypeHolder{MethodType: HTTPGet},
		Headers: map[string]string{"X-Test": "a"},
	}
	other := &Request{
		Path:    []string{"{{BaseURL}}"},
		Method:  HTTPMethodTypeHolder{MethodType: HTTPGet},
		Headers: map[string]string{"X-Test": "b"},
	}
	require.NotEqual(t, base.TmplClusterKey(), other.TmplClusterKey())
}

func TestTmplClusterKeyNilVsEmptyHeaders(t *testing.T) {
	noHeaders := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}}
	emptyHeaders := &Request{Path: []string{"{{BaseURL}}"}, Method: HTTPMethodTypeHolder{MethodType: HTTPGet}, Headers: map[string]string{}}
	require.Equal(t, noHeaders.TmplClusterKey(), emptyHeaders.TmplClusterKey(), "nil and empty headers should produce the same key")
}

func TestIsClusterableWithReqCondition(t *testing.T) {
	req := &Request{
		Path:   []string{"{{BaseURL}}"},
		Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		Operators: operators.Operators{
			Matchers: []*matchers.Matcher{
				{DSL: []string{"status_code_1 == 200"}},
			},
		},
	}
	require.False(t, req.IsClusterable(), "request with req-condition matchers should not be clusterable")
}

func TestTmplClusterKeyDiffersOnRequestBehaviorFields(t *testing.T) {
	base := func() *Request {
		return &Request{
			Path:   []string{"{{BaseURL}}"},
			Method: HTTPMethodTypeHolder{MethodType: HTTPGet},
		}
	}

	tests := []struct {
		name   string
		mutate func(*Request)
	}{
		{name: "disable-http-cache", mutate: func(r *Request) { r.DisableHTTPCache = true }},
		{name: "skip-secret-file", mutate: func(r *Request) { r.SkipSecretFile = true }},
		{name: "skip-variables-check", mutate: func(r *Request) { r.SkipVariablesCheck = true }},
		{name: "max-size", mutate: func(r *Request) { r.MaxSize = 1024 }},
		{name: "read-all", mutate: func(r *Request) { r.ForceReadAllBody = true }},
		{name: "digest-username", mutate: func(r *Request) { r.DigestAuthUsername = "admin" }},
		{name: "digest-password", mutate: func(r *Request) { r.DigestAuthPassword = "secret" }},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := base()
			b := base()
			tt.mutate(b)
			require.NotEqual(t, a.TmplClusterKey(), b.TmplClusterKey())
		})
	}
}

func TestTmplClusterKeyNoDelimiterCollisionsAndHeaderOrder(t *testing.T) {
	get := HTTPMethodTypeHolder{MethodType: HTTPGet}
	tests := []struct {
		name string
		a, b *Request
	}{
		{"path hyphen boundary", &Request{Path: []string{"{{BaseURL}}/a-b"}, Method: get}, &Request{Path: []string{"{{BaseURL}}/a", "b"}, Method: get}},
		{"multi-path hyphen boundary", &Request{Path: []string{"{{BaseURL}}/a", "{{BaseURL}}/b-c"}, Method: get}, &Request{Path: []string{"{{BaseURL}}/a-{{BaseURL}}/b", "c"}, Method: get}},
		{"digest auth boundary", &Request{Path: []string{"{{BaseURL}}"}, Method: get, DigestAuthUsername: "a:b", DigestAuthPassword: "c"}, &Request{Path: []string{"{{BaseURL}}"}, Method: get, DigestAuthUsername: "a", DigestAuthPassword: "b:c"}},
		{"header delimiter boundary", &Request{Path: []string{"{{BaseURL}}"}, Method: get, Headers: map[string]string{"a:b": "c"}}, &Request{Path: []string{"{{BaseURL}}"}, Method: get, Headers: map[string]string{"a": "b:c"}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			require.NotEqual(t, tt.a.TmplClusterKey(), tt.b.TmplClusterKey())
		})
	}

	h1 := map[string]string{"Accept": "application/json", "X-One": "1", "X-Two": "2"}
	h2 := map[string]string{"X-Two": "2", "Accept": "application/json", "X-One": "1"}
	r1 := &Request{Path: []string{"{{BaseURL}}"}, Method: get, Headers: h1}
	r2 := &Request{Path: []string{"{{BaseURL}}"}, Method: get, Headers: h2}
	require.Equal(t, r1.TmplClusterKey(), r2.TmplClusterKey())
}
