package templates

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/code"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/dns"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/http"
	"github.com/projectdiscovery/nuclei/v3/pkg/protocols/javascript"
)

// The matcher_type and extractor_type of a condition (-tc) cover every
// protocol that has operators, including code and javascript.
func TestConditionsSeeMatcherAndExtractorTypesOfCodeAndJavascript(t *testing.T) {
	ops := operators.Operators{
		Matchers:   []*matchers.Matcher{{Type: matchers.MatcherTypeHolder{MatcherType: matchers.DSLMatcher}}},
		Extractors: []*extractors.Extractor{{Type: extractors.ExtractorTypeHolder{ExtractorType: extractors.KValExtractor}}},
	}
	templates := map[string]*Template{
		"code":       {RequestsCode: []*code.Request{{Operators: ops}}},
		"javascript": {RequestsJavascript: []*javascript.Request{{Operators: ops}}},
	}
	for name, template := range templates {
		t.Run(name, func(t *testing.T) {
			filter, err := NewTagFilter(&TagFilterConfig{IncludeConditions: []string{"contains(matcher_type, 'dsl') && contains(extractor_type, 'kval')"}})
			require.NoError(t, err)
			matched, err := filter.Match(template, nil)
			require.NoError(t, err)
			require.True(t, matched, "the matcher and extractor types of a %s template are missing", name)
		})
	}
}

// http_method and body are available for a template that mixes http with a
// protocol Type() ranks first (dns here).
func TestConditionsHTTPFieldsOfMixedProtocolTemplate(t *testing.T) {
	template := &Template{
		RequestsDNS:  []*dns.Request{{}},
		RequestsHTTP: []*http.Request{{Method: http.HTTPMethodTypeHolder{MethodType: http.HTTPPost}, Body: "Needle"}},
	}
	filter, err := NewTagFilter(&TagFilterConfig{IncludeConditions: []string{"contains(http_method, 'POST') && contains(body, 'needle')"}})
	require.NoError(t, err)
	matched, err := filter.Match(template, nil)
	require.NoError(t, err)
	require.True(t, matched)
}
