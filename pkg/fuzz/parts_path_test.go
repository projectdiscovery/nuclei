package fuzz

import (
	"context"
	"net/http"
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/fuzz/component"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/common/contextargs"
	"github.com/projectdiscovery/nuclei/v3/pkg/types"
	"github.com/projectdiscovery/retryablehttp-go"
	urlutil "github.com/projectdiscovery/utils/url"
	"github.com/stretchr/testify/require"
)

func executePathRule(t *testing.T, targetURL string, rule *Rule) ([]string, error) {
	t.Helper()

	err := rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: newFuzzTestVariables(),
		Options:   &types.Options{},
	})
	require.NoError(t, err)

	req, err := retryablehttp.NewRequest(http.MethodGet, targetURL, nil)
	require.NoError(t, err)

	var uris []string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), targetURL),
		BaseRequest: req,
		Callback: func(gr GeneratedRequest) bool {
			uris = append(uris, gr.Request.Request.URL.RequestURI())
			return true
		},
	})
	return uris, err
}

func TestPathRuleInfixPreservesPercentEncodedSequences(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		targetURL    string
		mode         string
		payload      string
		expectedURIs []string
	}{
		{
			name:         "encoded space in middle",
			targetURL:    "https://example.com/a%20b",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/aX%20b"},
		},
		{
			name:         "single encoded space segment",
			targetURL:    "https://example.com/%20",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%20X"},
		},
		{
			name:         "two consecutive encoded spaces",
			targetURL:    "https://example.com/a%20%20b",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/a%20X%20b"},
		},
		{
			name:         "encoded slash in middle",
			targetURL:    "https://example.com/a%2Fb",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/aX%2Fb"},
		},
		{
			name:         "single encoded slash segment",
			targetURL:    "https://example.com/%2F",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%2FX"},
		},
		{
			name:         "lowercase encoded slash",
			targetURL:    "https://example.com/a%2fb",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/aX%2fb"},
		},
		{
			name:         "two encoded spaces only",
			targetURL:    "https://example.com/%20%20",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%20X%20"},
		},
		{
			name:         "encoded space at end",
			targetURL:    "https://example.com/ab%20",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/aXb%20"},
		},
		{
			name:         "encoded space at start",
			targetURL:    "https://example.com/%20ab",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%20Xab"},
		},
		{
			name:         "double-encoded percent stays intact",
			targetURL:    "https://example.com/%2520",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%25X20"},
		},
		{
			name:         "query string preserved with infix",
			targetURL:    "https://example.com/a%20b?k=1",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/aX%20b?k=1"},
		},
		{
			name:         "reserved delimiter payload in infix",
			targetURL:    "https://example.com/a%20b?k=1",
			mode:         "single",
			payload:      "?#",
			expectedURIs: []string{"/a%3F%23%20b?k=1"},
		},
		{
			name:         "multiple mode across encoded segments",
			targetURL:    "https://example.com/a%20b/a%2Fb",
			mode:         "multiple",
			payload:      "X",
			expectedURIs: []string{"/aX%20b/aX%2Fb"},
		},
		{
			name:         "utf8 percent-encoded segment keeps triplets intact",
			targetURL:    "https://example.com/%D0%BF",
			mode:         "single",
			payload:      "X",
			expectedURIs: []string{"/%D0X%BF"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part: component.RequestPathComponent,
				Type: "infix",
				Mode: tt.mode,
				Fuzz: SliceOrMapSlice{Value: []string{tt.payload}},
			}

			got, err := executePathRule(t, tt.targetURL, rule)
			require.NoError(t, err)
			require.Equal(t, tt.expectedURIs, got)
		})
	}
}

func TestPathRuleValuesFilterMatchesDecodedSegments(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name             string
		targetURL        string
		keys             []string
		valuesRegex      []string
		expectedURIs     []string
		expectNotApplied bool
	}{
		{
			name:         "decoded space filter matches encoded segment",
			targetURL:    "https://example.com/a%20b/other",
			valuesRegex:  []string{"^a b$"},
			expectedURIs: []string{"/X/other"},
		},
		{
			name:             "numeric regex does not falsely match encoded hex digits",
			targetURL:        "https://example.com/a%20b",
			valuesRegex:      []string{"[0-9]+"},
			expectNotApplied: true,
		},
		{
			name:             "non-whitespace regex does not falsely match encoded space",
			targetURL:        "https://example.com/a%20b",
			valuesRegex:      []string{`^\S+$`},
			expectNotApplied: true,
		},
		{
			name:             "encoded percent token does not falsely match decoded space",
			targetURL:        "https://example.com/a%20b",
			valuesRegex:      []string{"%20"},
			expectNotApplied: true,
		},
		{
			name:         "double-encoded percent decodes once and matches literal percent-20",
			targetURL:    "https://example.com/%2520/other",
			valuesRegex:  []string{"^%20$"},
			expectedURIs: []string{"/X/other"},
		},
		{
			name:         "decoded slash filter matches encoded slash segment",
			targetURL:    "https://example.com/files/a%2Fb/x",
			valuesRegex:  []string{"^a/b$"},
			expectedURIs: []string{"/files/X/x"},
		},
		{
			name:         "decoded question mark filter matches encoded question mark",
			targetURL:    "https://example.com/search/what%3Fx/1?q=1",
			valuesRegex:  []string{`^what\?x$`},
			expectedURIs: []string{"/search/X/1?q=1"},
		},
		{
			name:             "non-matching filter returns rule not applicable",
			targetURL:        "https://example.com/a%20b",
			valuesRegex:      []string{"^other$"},
			expectNotApplied: true,
		},
		{
			name:         "combined keys and values preserves OR semantics",
			targetURL:    "https://example.com/a%20b/other",
			keys:         []string{"2"},
			valuesRegex:  []string{"^a b$"},
			expectedURIs: []string{"/X/other", "/a%20b/X"},
		},
		{
			name:         "combined keys match even when decoded value filter does not",
			targetURL:    "https://example.com/a%20b/other",
			keys:         []string{"1"},
			valuesRegex:  []string{"%20"},
			expectedURIs: []string{"/X/other"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part:        component.RequestPathComponent,
				Type:        "replace",
				Mode:        "single",
				Keys:        tt.keys,
				ValuesRegex: tt.valuesRegex,
				Fuzz:        SliceOrMapSlice{Value: []string{"X"}},
			}

			got, err := executePathRule(t, tt.targetURL, rule)
			if tt.expectNotApplied {
				require.True(t, IsErrRuleNotApplicable(err), "expected ErrRuleNotApplicable, got: %v", err)
				require.Empty(t, got)
				return
			}
			require.NoError(t, err)
			require.ElementsMatch(t, tt.expectedURIs, got)
		})
	}
}

func TestPathRuleEncodedSlashPreservedAcrossRuleTypes(t *testing.T) {
	t.Parallel()

	t.Run("filtered encoded slash segment with prefix postfix infix", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			ruleType string
			payload  string
			expected string
		}{
			{ruleType: "prefix", payload: "P", expected: "/files/Pa%2Fb/x"},
			{ruleType: "postfix", payload: "S", expected: "/files/a%2FbS/x"},
			{ruleType: "infix", payload: "X", expected: "/files/aX%2Fb/x"},
		}

		for _, tc := range cases {
			t.Run(tc.ruleType, func(t *testing.T) {
				t.Parallel()

				rule := &Rule{
					Part:        component.RequestPathComponent,
					Type:        tc.ruleType,
					Mode:        "single",
					ValuesRegex: []string{"^a/b$"},
					Fuzz:        SliceOrMapSlice{Value: []string{tc.payload}},
				}

				got, err := executePathRule(t, "https://example.com/files/a%2Fb/x", rule)
				require.NoError(t, err)
				require.Equal(t, []string{tc.expected}, got)
			})
		}
	})

	t.Run("filtered encoded space segment with prefix postfix infix", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			ruleType string
			payload  string
			expected string
		}{
			{ruleType: "prefix", payload: "P", expected: "/Pa%20b"},
			{ruleType: "postfix", payload: "S", expected: "/a%20bS"},
			{ruleType: "infix", payload: "X", expected: "/aX%20b"},
		}

		for _, tc := range cases {
			t.Run(tc.ruleType, func(t *testing.T) {
				t.Parallel()

				rule := &Rule{
					Part:        component.RequestPathComponent,
					Type:        tc.ruleType,
					Mode:        "single",
					ValuesRegex: []string{"^a b$"},
					Fuzz:        SliceOrMapSlice{Value: []string{tc.payload}},
				}

				got, err := executePathRule(t, "https://example.com/a%20b", rule)
				require.NoError(t, err)
				require.Equal(t, []string{tc.expected}, got)
			})
		}
	})

	t.Run("single mode across all segments preserves encoded slash on reset", func(t *testing.T) {
		t.Parallel()

		cases := []struct {
			ruleType string
			payload  string
			expected []string
		}{
			{
				ruleType: "prefix",
				payload:  "P",
				expected: []string{
					"/Pfiles/a%2Fb/x",
					"/files/Pa%2Fb/x",
					"/files/a%2Fb/Px",
				},
			},
			{
				ruleType: "postfix",
				payload:  "S",
				expected: []string{
					"/filesS/a%2Fb/x",
					"/files/a%2FbS/x",
					"/files/a%2Fb/xS",
				},
			},
			{
				ruleType: "infix",
				payload:  "X",
				expected: []string{
					"/fiXles/a%2Fb/x",
					"/files/aX%2Fb/x",
					"/files/a%2Fb/xX",
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.ruleType, func(t *testing.T) {
				t.Parallel()

				rule := &Rule{
					Part: component.RequestPathComponent,
					Type: tc.ruleType,
					Mode: "single",
					Fuzz: SliceOrMapSlice{Value: []string{tc.payload}},
				}

				got, err := executePathRule(t, "https://example.com/files/a%2Fb/x", rule)
				require.NoError(t, err)
				require.ElementsMatch(t, tc.expected, got)
			})
		}
	})
}

func TestExecuteRuleTypesInfixPercentEdgeCases(t *testing.T) {
	t.Parallel()

	rule := &Rule{ruleType: infixRuleType}
	tests := []struct {
		name                   string
		value                  string
		payload                string
		preservePercentEscapes bool
		expected               string
	}{
		{name: "empty", value: "", payload: "X", preservePercentEscapes: true, expected: "X"},
		{name: "single char", value: "a", payload: "X", preservePercentEscapes: true, expected: "aX"},
		{name: "plain even", value: "base", payload: "X", preservePercentEscapes: true, expected: "baXse"},
		{name: "plain odd", value: "abc", payload: "X", preservePercentEscapes: true, expected: "aXbc"},
		{name: "invalid percent hex", value: "100%ZZ", payload: "X", preservePercentEscapes: true, expected: "100X%ZZ"},
		{name: "truncated percent at end", value: "a%2", payload: "X", preservePercentEscapes: true, expected: "aX%2"},
		{name: "trailing lone percent", value: "a%", payload: "X", preservePercentEscapes: true, expected: "aX%"},
		{name: "double percent before encoded space", value: "%%20b", payload: "X", preservePercentEscapes: true, expected: "%X%20b"},
		{name: "utf8 percent triplets", value: "%D0%BF", payload: "X", preservePercentEscapes: true, expected: "%D0X%BF"},
		{name: "encoded triplet only", value: "%20", payload: "X", preservePercentEscapes: true, expected: "%20X"},
		{name: "encoded triplet in middle", value: "a%20b", payload: "X", preservePercentEscapes: true, expected: "aX%20b"},
		{name: "non-path default split keeps byte midpoint", value: "%ab", payload: "X", preservePercentEscapes: false, expected: "%Xab"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			got := rule.executeRuleTypes(nil, tt.value, tt.payload, tt.preservePercentEscapes)
			require.Equal(t, tt.expected, got)
		})
	}
}

func TestHeaderRuleInfixPreservesDefaultSplitBehavior(t *testing.T) {
	t.Parallel()

	rule := &Rule{
		Part: component.RequestHeaderComponent,
		Type: "infix",
		Mode: "single",
		Fuzz: SliceOrMapSlice{Value: []string{"X"}},
	}
	err := rule.Compile(nil, &protocols.ExecutorOptions{
		Variables: newFuzzTestVariables(),
		Options:   &types.Options{},
	})
	require.NoError(t, err)

	const targetURL = "https://example.com/a%20b"
	req, err := retryablehttp.NewRequest(http.MethodGet, targetURL, nil)
	require.NoError(t, err)
	req.Header.Set("X-Test", "%ab")

	var gotHeaders []string
	err = rule.Execute(&ExecuteRuleInput{
		Input:       contextargs.NewWithInput(context.Background(), targetURL),
		BaseRequest: req,
		Callback: func(gr GeneratedRequest) bool {
			gotHeaders = append(gotHeaders, gr.Request.Header.Get("X-Test"))
			return true
		},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"%Xab"}, gotHeaders)
}

func TestPathRuleWithRequestPartAndUnsafeParsedURL(t *testing.T) {
	t.Parallel()

	t.Run("part request applies decoded path value filter only to path segment", func(t *testing.T) {
		t.Parallel()

		rule := &Rule{
			Part:        "request",
			Type:        "infix",
			Mode:        "single",
			ValuesRegex: []string{"^a b$"},
			Fuzz:        SliceOrMapSlice{Value: []string{"X"}},
		}

		got, err := executePathRule(t, "https://example.com/a%20b/other?k=v", rule)
		require.NoError(t, err)
		require.Equal(t, []string{"/aX%20b/other?k=v"}, got)
	})

	t.Run("unsafe parsed URL preserves encoded slash with infix and decoded filter", func(t *testing.T) {
		t.Parallel()

		const targetURL = "https://example.com/files/a%2Fb/x?k=v"
		parsed, err := urlutil.ParseAbsoluteURL(targetURL, true)
		require.NoError(t, err)
		req, err := retryablehttp.NewRequestFromURL(http.MethodGet, parsed, nil)
		require.NoError(t, err)

		rule := &Rule{
			Part:        component.RequestPathComponent,
			Type:        "infix",
			Mode:        "single",
			ValuesRegex: []string{"^a/b$"},
			Fuzz:        SliceOrMapSlice{Value: []string{"X"}},
		}
		err = rule.Compile(nil, &protocols.ExecutorOptions{
			Variables: newFuzzTestVariables(),
			Options:   &types.Options{},
		})
		require.NoError(t, err)

		var got []string
		err = rule.Execute(&ExecuteRuleInput{
			Input:       contextargs.NewWithInput(context.Background(), targetURL),
			BaseRequest: req,
			Callback: func(gr GeneratedRequest) bool {
				got = append(got, gr.Request.Request.URL.RequestURI())
				return true
			},
		})
		require.NoError(t, err)
		require.Equal(t, []string{"/files/aX%2Fb/x?k=v"}, got)
	})
}
