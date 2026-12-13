package protocols

import (
	"testing"

	"github.com/projectdiscovery/nuclei/v3/pkg/operators"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/extractors"
	"github.com/projectdiscovery/nuclei/v3/pkg/operators/matchers"
	"github.com/stretchr/testify/require"
)

var testPartDefinitions = map[string]string{
	"body":        "response body",
	"header":      "response headers",
	"duration":    "request duration",
	"status_code": "status code",
}

func testMatcher(part string) *matchers.Matcher {
	return &matchers.Matcher{Part: part, Type: matchers.MatcherTypeHolder{MatcherType: matchers.WordsMatcher}, Words: []string{"x"}}
}

func TestValidateOperatorPartsAcceptsPublishedParts(t *testing.T) {
	for _, part := range []string{"", "body", "header", "duration", "status_code"} {
		ops := &operators.Operators{Matchers: []*matchers.Matcher{testMatcher(part)}}
		require.NoError(t, ValidateOperatorParts("testproto", testPartDefinitions, ops), "part %q should be accepted", part)
	}
}

func TestValidateOperatorPartsAcceptsNumberedParts(t *testing.T) {
	// req-condition exposes numbered copies of a published part, such as
	// body_1, and the number is not part of the published name.
	for _, part := range []string{"body_1", "header_12", "duration_3"} {
		ops := &operators.Operators{Matchers: []*matchers.Matcher{testMatcher(part)}}
		require.NoError(t, ValidateOperatorParts("testproto", testPartDefinitions, ops), "part %q should be accepted", part)
	}
}

func TestValidateOperatorPartsRejectsUnknownPart(t *testing.T) {
	ops := &operators.Operators{Matchers: []*matchers.Matcher{testMatcher("totally_made_up")}}
	err := ValidateOperatorParts("testproto", testPartDefinitions, ops)
	require.Error(t, err)
	require.Contains(t, err.Error(), "totally_made_up")
	require.Contains(t, err.Error(), "testproto matcher 1")
	require.Contains(t, err.Error(), "testproto parts are: body, duration, header, status_code")
}

func TestValidateOperatorPartsRejectsNumberedUnknownPart(t *testing.T) {
	ops := &operators.Operators{Matchers: []*matchers.Matcher{testMatcher("made_up_1")}}
	err := ValidateOperatorParts("testproto", testPartDefinitions, ops)
	require.Error(t, err)
	require.Contains(t, err.Error(), "made_up_1")
}

func TestValidateOperatorPartsChecksExtractors(t *testing.T) {
	ops := &operators.Operators{Extractors: []*extractors.Extractor{{
		Part:  "also_made_up",
		Type:  extractors.ExtractorTypeHolder{ExtractorType: extractors.RegexExtractor},
		Regex: []string{"x"},
	}}}
	err := ValidateOperatorParts("testproto", testPartDefinitions, ops)
	require.Error(t, err)
	require.Contains(t, err.Error(), "also_made_up")
	require.Contains(t, err.Error(), "testproto extractor 1")
}

func TestValidateOperatorPartsIgnoresMissingInput(t *testing.T) {
	require.NoError(t, ValidateOperatorParts("testproto", testPartDefinitions, nil))
	require.NoError(t, ValidateOperatorParts("testproto", nil, &operators.Operators{
		Matchers: []*matchers.Matcher{testMatcher("made_up")},
	}))
	require.NoError(t, ValidateOperatorParts("testproto", testPartDefinitions, &operators.Operators{
		Matchers: []*matchers.Matcher{nil},
	}))
}
