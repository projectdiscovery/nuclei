package fuzz

import (
	"context"
	"net/http"
	"regexp"
	"strconv"
	"strings"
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

			got := rule.executeRuleTypes(nil, tt.value, tt.payload, tt.preservePercentEscapes, nil)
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

func TestPathRuleLonePercentInPayloadDoesNotConsumeAdjacentHex(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		targetURL    string
		ruleType     string
		payload      string
		expectedURIs []string
	}{
		{
			name:         "prefix lone percent before hex segment",
			targetURL:    "https://example.com/abc",
			ruleType:     "prefix",
			payload:      "%",
			expectedURIs: []string{"/%25abc"},
		},
		{
			name:         "prefix partial percent escape before hex segment",
			targetURL:    "https://example.com/abc",
			ruleType:     "prefix",
			payload:      "%2",
			expectedURIs: []string{"/%252abc"},
		},
		{
			name:         "prefix valid pre-encoded space stays intact",
			targetURL:    "https://example.com/abc",
			ruleType:     "prefix",
			payload:      "%20",
			expectedURIs: []string{"/%20abc"},
		},
		{
			name:         "prefix valid pre-encoded traversal stays intact",
			targetURL:    "https://example.com/abc",
			ruleType:     "prefix",
			payload:      "%2e%2e%2f",
			expectedURIs: []string{"/%2e%2e%2fabc"},
		},
		{
			name:         "prefix reserved chars encoded cleanly",
			targetURL:    "https://example.com/abc",
			ruleType:     "prefix",
			payload:      "a?b#c",
			expectedURIs: []string{"/a%3Fb%23cabc"},
		},
		{
			name:         "postfix lone percent encoded cleanly",
			targetURL:    "https://example.com/abc",
			ruleType:     "postfix",
			payload:      "%",
			expectedURIs: []string{"/abc%25"},
		},
		{
			name:         "infix lone percent before hex chars",
			targetURL:    "https://example.com/aabc",
			ruleType:     "infix",
			payload:      "%",
			expectedURIs: []string{"/aa%25bc"},
		},
		{
			name:         "infix partial percent before hex chars",
			targetURL:    "https://example.com/aabc",
			ruleType:     "infix",
			payload:      "%2",
			expectedURIs: []string{"/aa%252bc"},
		},
		{
			name:         "infix lone percent next to encoded space",
			targetURL:    "https://example.com/a%20b",
			ruleType:     "infix",
			payload:      "%",
			expectedURIs: []string{"/a%25%20b"},
		},
		{
			name:         "infix pre-encoded payload next to encoded space",
			targetURL:    "https://example.com/a%20b",
			ruleType:     "infix",
			payload:      "%2e%2e%2f",
			expectedURIs: []string{"/a%2e%2e%2f%20b"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part: component.RequestPathComponent,
				Type: tt.ruleType,
				Mode: "single",
				Fuzz: SliceOrMapSlice{Value: []string{tt.payload}},
			}

			got, err := executePathRule(t, tt.targetURL, rule)
			require.NoError(t, err)
			require.Equal(t, tt.expectedURIs, got)
		})
	}
}

func TestPathRuleReplaceRegexPreservesPercentEscapes(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		targetURL    string
		valuesRegex  []string
		replaceRegex string
		payload      string
		expectedURIs []string
	}{
		{
			name:         "numeric regex skips hex digits in encoded dot",
			targetURL:    "https://example.com/item%2E123",
			replaceRegex: `[0-9]+`,
			payload:      "X",
			expectedURIs: []string{"/item%2EX"},
		},
		{
			name:         "regex matches decoded dot and replaces triplet",
			targetURL:    "https://example.com/item%2E123",
			replaceRegex: `\.`,
			payload:      "-",
			expectedURIs: []string{"/item-123"},
		},
		{
			name:         "untouched encoded slash preserved next to match",
			targetURL:    "https://example.com/a%2Fb123",
			replaceRegex: `[0-9]+`,
			payload:      "X",
			expectedURIs: []string{"/a%2FbX"},
		},
		{
			name:         "regex matches decoded space",
			targetURL:    "https://example.com/a%20b",
			replaceRegex: ` `,
			payload:      "X",
			expectedURIs: []string{"/aXb"},
		},
		{
			name:         "lone percent in replacement does not consume adjacent hex",
			targetURL:    "https://example.com/abc",
			replaceRegex: `a`,
			payload:      "%",
			expectedURIs: []string{"/%25bc"},
		},
		{
			name:         "partial percent in replacement does not consume adjacent hex",
			targetURL:    "https://example.com/abc",
			replaceRegex: `a`,
			payload:      "%2",
			expectedURIs: []string{"/%252bc"},
		},
		{
			name:         "pre-encoded replacement preserved on decoded match",
			targetURL:    "https://example.com/a%20b",
			replaceRegex: `a b`,
			payload:      "%2e%2e%2f",
			expectedURIs: []string{"/%2e%2e%2f"},
		},
		{
			name:         "backreference expands captured group while preserving escapes",
			targetURL:    "https://example.com/item%2E123",
			replaceRegex: `([0-9]+)`,
			payload:      "${1}_ok",
			expectedURIs: []string{"/item%2E123_ok"},
		},
		{
			name:         "unbraced and named backreference expand while preserving escapes",
			targetURL:    "https://example.com/item%2E123",
			replaceRegex: `(?P<num>[0-9]+)`,
			payload:      "$1-$num",
			expectedURIs: []string{"/item%2E123-123"},
		},
		{
			name:         "escaped dollar literal in replacement",
			targetURL:    "https://example.com/item%2E123",
			replaceRegex: `([0-9]+)`,
			payload:      "$$1",
			expectedURIs: []string{"/item%2E$1"},
		},
		{
			name:         "backreference capturing percent stays encoded",
			targetURL:    "https://example.com/%25ab",
			replaceRegex: `(%)`,
			payload:      "$1",
			expectedURIs: []string{"/%25ab"},
		},
		{
			name:         "backreference capturing encoded slash preserves escape",
			targetURL:    "https://example.com/a%2Fb",
			replaceRegex: `^(.*)$`,
			payload:      "x$1",
			expectedURIs: []string{"/xa%2Fb"},
		},
		{
			name:         "backreference capturing double-encoded space preserves encoding level",
			targetURL:    "https://example.com/a%2520b",
			replaceRegex: `(a%20)`,
			payload:      "$1",
			expectedURIs: []string{"/a%2520b"},
		},
		{
			name:         "bare percent before backreference does not merge with captured hex",
			targetURL:    "https://example.com/abc",
			replaceRegex: `(ab)`,
			payload:      "%$1",
			expectedURIs: []string{"/%25abc"},
		},
		{
			name:         "unmatched optional capture group expands to empty while preserving escapes",
			targetURL:    "https://example.com/a%2Fb",
			replaceRegex: `(a)(z)?(/b)`,
			payload:      "$1$2$3",
			expectedURIs: []string{"/a%2Fb"},
		},
		{
			name:         "whole match backreference preserves encoded slash",
			targetURL:    "https://example.com/a%2Fb",
			replaceRegex: `a/b`,
			payload:      "x${0}y",
			expectedURIs: []string{"/xa%2Fby"},
		},
		{
			name:         "zero-length start anchor with lone percent before hex",
			targetURL:    "https://example.com/abc",
			replaceRegex: `^`,
			payload:      "%",
			expectedURIs: []string{"/%25abc"},
		},
		{
			name:         "zero-length start anchor with lone percent",
			targetURL:    "https://example.com/a%20b",
			replaceRegex: `^`,
			payload:      "%",
			expectedURIs: []string{"/%25a%20b"},
		},
		{
			name:         "zero-length end anchor with lone percent",
			targetURL:    "https://example.com/a%20b",
			replaceRegex: `$`,
			payload:      "%",
			expectedURIs: []string{"/a%20b%25"},
		},
		{
			name:         "empty replacement deletes match and preserves encoded slash",
			targetURL:    "https://example.com/a%2Fb123",
			replaceRegex: `[0-9]+`,
			payload:      "",
			expectedURIs: []string{"/a%2Fb"},
		},
		{
			name:         "zero-length repeating match preserves encoded space",
			targetURL:    "https://example.com/a%20b",
			replaceRegex: `a*`,
			payload:      "X",
			expectedURIs: []string{"/X%20XbX"},
		},
		{
			name:         "utf8 encoded rune matched and replaced as single character",
			targetURL:    "https://example.com/%D0%BF1",
			replaceRegex: `п`,
			payload:      "x",
			expectedURIs: []string{"/x1"},
		},
		{
			name:         "utf8 encoded rune preserved when adjacent ascii matches",
			targetURL:    "https://example.com/%D0%BF1",
			replaceRegex: `[0-9]+`,
			payload:      "2",
			expectedURIs: []string{"/%D0%BF2"},
		},
		{
			name:         "invalid utf8 percent escapes preserved when adjacent ascii matches",
			targetURL:    "https://example.com/a%FF%FE123",
			replaceRegex: `[0-9]+`,
			payload:      "X",
			expectedURIs: []string{"/a%FF%FEX"},
		},
		{
			name:         "no regex match leaves encoded segment untouched",
			targetURL:    "https://example.com/a%2Fb",
			replaceRegex: `nomatch`,
			payload:      "X",
			expectedURIs: []string{"/a%2Fb"},
		},
		{
			name:         "reserved delimiter chars in replacement with query preserved",
			targetURL:    "https://example.com/item%2E123?k=1",
			replaceRegex: `[0-9]+`,
			payload:      "X?Y#Z",
			expectedURIs: []string{"/item%2EX%3FY%23Z?k=1"},
		},
		{
			name:         "combined with values filter on decoded segment",
			targetURL:    "https://example.com/item%2E123/other",
			valuesRegex:  []string{`^item\.123$`},
			replaceRegex: `[0-9]+`,
			payload:      "X",
			expectedURIs: []string{"/item%2EX/other"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part:         component.RequestPathComponent,
				Type:         "replace-regex",
				Mode:         "single",
				ValuesRegex:  tt.valuesRegex,
				ReplaceRegex: tt.replaceRegex,
				Fuzz:         SliceOrMapSlice{Value: []string{tt.payload}},
			}

			got, err := executePathRule(t, tt.targetURL, rule)
			require.NoError(t, err)
			require.Equal(t, tt.expectedURIs, got)
		})
	}
}

func TestHeaderRulePreservesRawPercentBehavior(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		ruleType     string
		replaceRegex string
		headerValue  string
		payload      string
		expected     string
	}{
		{
			name:        "prefix lone percent stays raw in header",
			ruleType:    "prefix",
			headerValue: "abc",
			payload:     "%",
			expected:    "%abc",
		},
		{
			name:        "infix lone percent stays raw in header",
			ruleType:    "infix",
			headerValue: "aabc",
			payload:     "%",
			expected:    "aa%bc",
		},
		{
			name:         "replace-regex runs on raw header value",
			ruleType:     "replace-regex",
			replaceRegex: `[0-9]+`,
			headerValue:  "item%2E123",
			payload:      "X",
			expected:     "item%XEX",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part:         component.RequestHeaderComponent,
				Type:         tt.ruleType,
				Mode:         "single",
				ReplaceRegex: tt.replaceRegex,
				Fuzz:         SliceOrMapSlice{Value: []string{tt.payload}},
			}
			err := rule.Compile(nil, &protocols.ExecutorOptions{
				Variables: newFuzzTestVariables(),
				Options:   &types.Options{},
			})
			require.NoError(t, err)

			const targetURL = "https://example.com/test"
			req, err := retryablehttp.NewRequest(http.MethodGet, targetURL, nil)
			require.NoError(t, err)
			req.Header.Set("X-Test", tt.headerValue)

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
			require.Equal(t, []string{tt.expected}, gotHeaders)
		})
	}
}

func TestReplaceRegexPreservingPercentEscapesDirect(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name        string
		pattern     string
		value       string
		replacement string
		expected    string
	}{
		{
			name:        "empty value with start anchor and lone percent",
			pattern:     `^`,
			value:       "",
			replacement: "%",
			expected:    "%25",
		},
		{
			name:        "empty value with end anchor and pre-encoded escape",
			pattern:     `$`,
			value:       "",
			replacement: "%20",
			expected:    "%20",
		},
		{
			name:        "invalid percent sequence in value kept as literal",
			pattern:     `[0-9]+`,
			value:       "100%ZZ42",
			replacement: "X",
			expected:    "X%ZZX",
		},
		{
			name:        "fast path without percent signs",
			pattern:     `[0-9]+`,
			value:       "item123",
			replacement: "X",
			expected:    "itemX",
		},
		{
			name:        "word boundary zero-length match around encoded space",
			pattern:     `\b`,
			value:       "a%20b",
			replacement: "%",
			expected:    "%25a%25%20%25b%25",
		},
		{
			name:        "backreference preserves encoded slash",
			pattern:     `^(.*)$`,
			value:       "a%2Fb",
			replacement: "x$1",
			expected:    "xa%2Fb",
		},
		{
			name:        "backreference preserves double-encoded space",
			pattern:     `(a%20)`,
			value:       "a%2520b",
			replacement: "$1",
			expected:    "a%2520b",
		},
		{
			name:        "bare percent before backreference escapes before expansion",
			pattern:     `(ab)`,
			value:       "abc",
			replacement: "%$1",
			expected:    "%25abc",
		},
		{
			name:        "unmatched optional group keeps negative indices",
			pattern:     `(a)(z)?(/b)`,
			value:       "a%2Fb",
			replacement: "$1$2$3",
			expected:    "a%2Fb",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			re := regexp.MustCompile(tt.pattern)
			got := replaceRegexPreservingPercentEscapes(re, tt.value, tt.replacement)
			require.Equal(t, tt.expected, got)
		})
	}

	t.Run("nil regexp returns value unchanged", func(t *testing.T) {
		t.Parallel()

		require.Equal(t, "a%20b", replaceRegexPreservingPercentEscapes(nil, "a%20b", "X"))
	})

	t.Run("EscapeInvalidPercentEscapes idempotency", func(t *testing.T) {
		t.Parallel()

		inputs := []struct {
			raw      string
			expected string
		}{
			{raw: "", expected: ""},
			{raw: "plain", expected: "plain"},
			{raw: "%", expected: "%25"},
			{raw: "%2", expected: "%252"},
			{raw: "%20", expected: "%20"},
			{raw: "%%20", expected: "%25%20"},
			{raw: "a?b#c", expected: "a?b#c"},
			{raw: "[SLEEPTIME]", expected: "[SLEEPTIME]"},
			{raw: "%[RANDSTR]%", expected: "%25[RANDSTR]%25"},
			{raw: "%2e%2e%2f", expected: "%2e%2e%2f"},
		}
		for _, tc := range inputs {
			once := component.EscapeInvalidPercentEscapes(tc.raw)
			require.Equal(t, tc.expected, once)
			require.Equal(t, once, component.EscapeInvalidPercentEscapes(once))
		}
	})
}

func TestPathRuleApplyPayloadInitialTransformationMarkers(t *testing.T) {
	t.Parallel()

	transform := func(data string, params map[string]interface{}) string {
		if v, ok := params["sleep_duration"].(int); ok {
			data = strings.ReplaceAll(data, "[SLEEPTIME]", strconv.Itoa(v))
		}
		data = strings.ReplaceAll(data, "[RANDSTR]", "abCD")
		return data
	}

	tests := []struct {
		name                    string
		targetURL               string
		ruleType                string
		replaceRegex            string
		payload                 string
		expectedURI             string
		expectedValue           string
		expectedOriginalPayload string
	}{
		{
			name:                    "prefix preserves RANDSTR marker and escapes surrounding bare percents",
			targetURL:               "https://example.com/abc",
			ruleType:                "prefix",
			payload:                 "%[RANDSTR]%",
			expectedURI:             "/%25abCD%25abc",
			expectedValue:           "%25abCD%25abc",
			expectedOriginalPayload: "%25[RANDSTR]%25abc",
		},
		{
			name:                    "postfix preserves SLEEPTIME marker",
			targetURL:               "https://example.com/item%2E123",
			ruleType:                "postfix",
			payload:                 "-[SLEEPTIME]",
			expectedURI:             "/item%2E123-7",
			expectedValue:           "item%2E123-7",
			expectedOriginalPayload: "item%2E123-[SLEEPTIME]",
		},
		{
			name:                    "infix preserves RANDSTR marker next to encoded space",
			targetURL:               "https://example.com/a%20b",
			ruleType:                "infix",
			payload:                 "%[RANDSTR]%",
			expectedURI:             "/a%25abCD%25%20b",
			expectedValue:           "a%25abCD%25%20b",
			expectedOriginalPayload: "a%25[RANDSTR]%25%20b",
		},
		{
			name:                    "replace-regex preserves SLEEPTIME marker and untouched percent escape",
			targetURL:               "https://example.com/item%2E123",
			ruleType:                "replace-regex",
			replaceRegex:            `[0-9]+`,
			payload:                 "[SLEEPTIME]",
			expectedURI:             "/item%2E7",
			expectedValue:           "item%2E7",
			expectedOriginalPayload: "item%2E[SLEEPTIME]",
		},
		{
			name:                    "replace-regex preserves RANDSTR marker with bare percents",
			targetURL:               "https://example.com/item%2E123",
			ruleType:                "replace-regex",
			replaceRegex:            `[0-9]+`,
			payload:                 "%[RANDSTR]%",
			expectedURI:             "/item%2E%25abCD%25",
			expectedValue:           "item%2E%25abCD%25",
			expectedOriginalPayload: "item%2E%25[RANDSTR]%25",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part:         component.RequestPathComponent,
				Type:         tt.ruleType,
				Mode:         "single",
				ReplaceRegex: tt.replaceRegex,
				Fuzz:         SliceOrMapSlice{Value: []string{tt.payload}},
			}
			err := rule.Compile(nil, &protocols.ExecutorOptions{
				Variables: newFuzzTestVariables(),
				Options:   &types.Options{},
			})
			require.NoError(t, err)

			req, err := retryablehttp.NewRequest(http.MethodGet, tt.targetURL, nil)
			require.NoError(t, err)

			var got []GeneratedRequest
			err = rule.Execute(&ExecuteRuleInput{
				Input:                             contextargs.NewWithInput(context.Background(), tt.targetURL),
				BaseRequest:                       req,
				ApplyPayloadInitialTransformation: transform,
				AnalyzerParams:                    map[string]interface{}{"sleep_duration": 7},
				Callback: func(gr GeneratedRequest) bool {
					got = append(got, gr)
					return true
				},
			})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, tt.expectedURI, got[0].Request.Request.URL.RequestURI())
			require.Equal(t, tt.expectedValue, got[0].Value)
			require.Equal(t, tt.expectedOriginalPayload, got[0].OriginalPayload)
		})
	}
}

func TestPathRuleGeneratedRequestValueStaysUnencodedForAnalyzers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		targetURL     string
		ruleType      string
		replaceRegex  string
		payload       string
		expectedValue string
		expectedURI   string
	}{
		{
			name:          "prefix keeps raw quote in gr.Value and encodes in RequestURI",
			targetURL:     "https://example.com/seg",
			ruleType:      "prefix",
			payload:       `old"`,
			expectedValue: `old"seg`,
			expectedURI:   "/old%22seg",
		},
		{
			name:          "postfix keeps raw quote in gr.Value and encodes in RequestURI",
			targetURL:     "https://example.com/seg",
			ruleType:      "postfix",
			payload:       `old"`,
			expectedValue: `segold"`,
			expectedURI:   "/segold%22",
		},
		{
			name:          "infix keeps raw quote in gr.Value and encodes in RequestURI",
			targetURL:     "https://example.com/seg",
			ruleType:      "infix",
			payload:       `old"`,
			expectedValue: `sold"eg`,
			expectedURI:   "/sold%22eg",
		},
		{
			name:          "replace-regex keeps raw quote in gr.Value and encodes in RequestURI",
			targetURL:     "https://example.com/item%2E123",
			ruleType:      "replace-regex",
			replaceRegex:  `[0-9]+`,
			payload:       `old"`,
			expectedValue: `item%2Eold"`,
			expectedURI:   "/item%2Eold%22",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part:         component.RequestPathComponent,
				Type:         tt.ruleType,
				Mode:         "single",
				ReplaceRegex: tt.replaceRegex,
				Fuzz:         SliceOrMapSlice{Value: []string{tt.payload}},
			}
			err := rule.Compile(nil, &protocols.ExecutorOptions{
				Variables: newFuzzTestVariables(),
				Options:   &types.Options{},
			})
			require.NoError(t, err)

			req, err := retryablehttp.NewRequest(http.MethodGet, tt.targetURL, nil)
			require.NoError(t, err)

			var got []GeneratedRequest
			err = rule.Execute(&ExecuteRuleInput{
				Input:       contextargs.NewWithInput(context.Background(), tt.targetURL),
				BaseRequest: req,
				Callback: func(gr GeneratedRequest) bool {
					got = append(got, gr)
					return true
				},
			})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, tt.expectedValue, got[0].Value)
			require.Equal(t, tt.expectedURI, got[0].Request.Request.URL.RequestURI())
		})
	}
}

func TestPathRuleGeneratedRequestDecodedValueForAnalyzers(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name          string
		targetURL     string
		ruleType      string
		payload       string
		expectedValue string
		expectedDec   string
		expectedURI   string
	}{
		{
			name:          "postfix on encoded space decodes for reflection",
			targetURL:     "https://example.com/a%20b",
			ruleType:      "postfix",
			payload:       "MARK",
			expectedValue: "a%20bMARK",
			expectedDec:   "a bMARK",
			expectedURI:   "/a%20bMARK",
		},
		{
			name:          "prefix with bare percent decodes to a literal percent",
			targetURL:     "https://example.com/seg",
			ruleType:      "prefix",
			payload:       "%",
			expectedValue: "%25seg",
			expectedDec:   "%seg",
			expectedURI:   "/%25seg",
		},
		{
			name:          "encoded delimiter stays encoded in value and decodes for reflection",
			targetURL:     "https://example.com/a%2Fb",
			ruleType:      "postfix",
			payload:       "MARK",
			expectedValue: "a%2FbMARK",
			expectedDec:   "a/bMARK",
			expectedURI:   "/a%2FbMARK",
		},
		{
			name:          "replace with mixed valid and invalid escapes decodes for reflection",
			targetURL:     "https://example.com/seg",
			ruleType:      "replace",
			payload:       "a%20b%MARK",
			expectedValue: "a%20b%MARK",
			expectedDec:   "a b%MARK",
			expectedURI:   "/a%20b%25MARK",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			rule := &Rule{
				Part: component.RequestPathComponent,
				Type: tt.ruleType,
				Mode: "single",
				Fuzz: SliceOrMapSlice{Value: []string{tt.payload}},
			}
			err := rule.Compile(nil, &protocols.ExecutorOptions{
				Variables: newFuzzTestVariables(),
				Options:   &types.Options{},
			})
			require.NoError(t, err)

			req, err := retryablehttp.NewRequest(http.MethodGet, tt.targetURL, nil)
			require.NoError(t, err)

			var got []GeneratedRequest
			err = rule.Execute(&ExecuteRuleInput{
				Input:       contextargs.NewWithInput(context.Background(), tt.targetURL),
				BaseRequest: req,
				Callback: func(gr GeneratedRequest) bool {
					got = append(got, gr)
					return true
				},
			})
			require.NoError(t, err)
			require.Len(t, got, 1)
			require.Equal(t, tt.expectedValue, got[0].Value)
			require.Equal(t, tt.expectedDec, got[0].DecodedValue)
			require.Equal(t, tt.expectedURI, got[0].Request.Request.URL.RequestURI())
		})
	}
}
